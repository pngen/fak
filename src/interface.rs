//! Decision interface for the FAK layer: the ops a gate may call over the
//! AGIOS wire protocol, and the daemon entry point that serves them. Every op
//! is a pure function of its request; the layer keeps no state between calls.

use crate::agios_wire::{self, decode, wire_struct, ToWire, Value, WireSchema};
use crate::{
    CapabilityManifest, CostLedger, ExecutionTrace, InvariantDSL, InvariantSpec, PolicyIR, ProofBundle, ProofEngine,
    ProofWitness, Verifier,
};

pub const LAYER: &str = env!("CARGO_PKG_NAME");

/// Request body for `parse_invariant`: invariant DSL text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParseRequest {
    pub spec: String,
}
wire_struct!(ParseRequest { spec: String });

/// Request body for `verify_invariants`: the governance artifacts and the
/// invariants to prove over them.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct VerifyRequest {
    pub trace: ExecutionTrace,
    pub capabilities: CapabilityManifest,
    pub cost_ledger: CostLedger,
    pub policy_ir: PolicyIR,
    pub invariants: Vec<InvariantSpec>,
}
wire_struct!(VerifyRequest {
    trace: ExecutionTrace,
    capabilities: CapabilityManifest,
    cost_ledger: CostLedger,
    policy_ir: PolicyIR,
    invariants: Vec<InvariantSpec>,
});

/// Request body for `generate_bundle`.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct BundleRequest {
    pub witnesses: Vec<ProofWitness>,
}
wire_struct!(BundleRequest { witnesses: Vec<ProofWitness> });

const OPS: &[(&str, &str, &str)] = &[
    ("describe", "null", "description"),
    ("parse_invariant", "ParseRequest", "InvariantSpec"),
    ("verify_invariants", "VerifyRequest", "ProofWitness"),
    ("generate_bundle", "BundleRequest", "ProofBundle"),
    ("verify_bundle", "ProofBundle", "BundleResult"),
];

/// What the protocol enforces for this layer. Each decision op's verdict:
/// where it sits in the result, and the one value that approves.
/// The layer keeps state between calls, so every request must name the
/// epoch it was made for.
const RULES: agios_wire::Rules = agios_wire::Rules {
    verdicts: &[
        ("verify_bundle", "success", "true"),
        ("verify_invariants", "counterexamples", "[]"),
    ],
    epoch_bound: true,
};

pub(crate) struct State {
    engine: ProofEngine,
    verifier: Verifier,
}

impl State {
    pub(crate) fn new() -> Self {
        Self { engine: ProofEngine::new(), verifier: Verifier::new() }
    }
}

pub(crate) fn handle(state: &mut State, op: &str, request: &Value) -> Result<Value, String> {
    match op {
        "describe" => {
            decode::<()>(op, request)?;
            let mut schemas = crate::wire_impls::wire_schemas();
            schemas.push(ParseRequest::wire_schema());
            schemas.push(VerifyRequest::wire_schema());
            schemas.push(BundleRequest::wire_schema());
            schemas.extend(crate::agios_wire_json::json_schemas());
            Ok(agios_wire::describe(LAYER, OPS, schemas))
        }
        "parse_invariant" => {
            let r: ParseRequest = decode(op, request)?;
            InvariantDSL::parse_invariant(&r.spec).map(|spec| spec.to_wire()).map_err(|e| e.to_string())
        }
        "verify_invariants" => {
            let r: VerifyRequest = decode(op, request)?;
            state
                .engine
                .verify_invariants(&r.trace, &r.capabilities, &r.cost_ledger, &r.policy_ir, &r.invariants)
                .map(|witness| witness.to_wire())
                .map_err(|e| e.to_string())
        }
        "generate_bundle" => {
            let r: BundleRequest = decode(op, request)?;
            state.engine.generate_bundle(&r.witnesses).map(|bundle| bundle.to_wire()).map_err(|e| e.to_string())
        }
        "verify_bundle" => {
            let bundle: ProofBundle = decode(op, request)?;
            Ok(state.verifier.verify_bundle(&bundle).to_wire())
        }
        _ => Err(format!("unknown op `{}`", op)),
    }
}

/// Runs the layer process. With AGIOS_GATE_TOKEN set it serves decisions on
/// a loopback endpoint announced to aigosd; without it no interface starts.
pub fn run() -> ! {
    println!("{} layer running...", LAYER);
    match agios_wire::token_from_env() {
        Some(token) => {
            let mut state = State::new();
            if let Err(error) = agios_wire::serve_rules(LAYER, token, RULES, move |op, request| handle(&mut state, op, request)) {
                // serve() retries its listener; it never ends while the layer can serve.
                eprintln!("{} decision interface stopped: {}", LAYER, error);
            }
        }
        None => eprintln!(
            "{} decision interface disabled: {} must hold at least {} bytes",
            LAYER,
            agios_wire::TOKEN_ENV,
            agios_wire::MIN_TOKEN_BYTES
        ),
    }
    loop {
        std::thread::sleep(std::time::Duration::from_secs(3600));
    }
}

#[cfg(test)]
mod interface_tests {
    use super::*;
    use crate::agios_wire::{call, obj, parse, serve_on, to_json};
    use crate::ProofType;
    use std::collections::HashMap;
    use std::net::TcpListener;

    const TOKEN: &[u8] = b"pilot-token-0123456789abcdefghijkl";

    // The fixtures from tests/integration_tests.rs.
    fn verify_request(postcondition: &str) -> VerifyRequest {
        let mut graph = HashMap::new();
        graph.insert("admin".to_string(), vec!["read".to_string(), "write".to_string()]);
        let mut ast = serde_json::Map::new();
        ast.insert("rules".to_string(), serde_json::json!([]));
        VerifyRequest {
            trace: ExecutionTrace::new(
                "trace-001".to_string(),
                vec![serde_json::json!({"step": 1, "action": "init"})],
                serde_json::Map::new(),
            ),
            capabilities: CapabilityManifest::new(
                "cap-001".to_string(),
                "agent-001".to_string(),
                vec!["read".to_string()],
                graph,
                serde_json::Map::new(),
            ),
            cost_ledger: CostLedger::new(
                "cost-001".to_string(),
                vec![serde_json::json!({"op": "inference", "cost": 0.001})],
                0.001,
                serde_json::Map::new(),
            ),
            policy_ir: PolicyIR::new("policy-001".to_string(), ast, vec![0x00, 0x01], serde_json::Map::new()),
            invariants: vec![InvariantSpec::new(
                "cost_bound".to_string(),
                "Cost must stay within the bound".to_string(),
                None,
                Some(postcondition.to_string()),
                vec![],
                ProofType::EconomicInvariance,
            )],
        }
    }

    fn success(result: &Value) -> &Value {
        result.get("success").expect("success")
    }

    #[test]
    fn verify_bundle_and_replay_match_the_engine() {
        let mut state = State::new();
        let req = verify_request("total_cost >= 0");
        let witness = handle(&mut state, "verify_invariants", &req.to_wire()).expect("verify");
        let direct = ProofEngine::new()
            .verify_invariants(&req.trace, &req.capabilities, &req.cost_ledger, &req.policy_ir, &req.invariants)
            .unwrap();
        assert_eq!(witness, direct.to_wire());
        assert_eq!(witness.get("counterexamples"), Some(&Value::Array(vec![])));

        // The witness survives the wire exactly: the verifier recomputes its
        // proof id from the content and accepts it.
        let bundle = handle(&mut state, "generate_bundle", &obj(vec![("witnesses", Value::Array(vec![witness]))]))
            .expect("bundle");
        let verdict = handle(&mut state, "verify_bundle", &bundle).expect("verify bundle");
        assert_eq!(success(&verdict), &Value::Bool(true), "{}", to_json(&verdict));

        let tampered = parse(&to_json(&bundle).replace("total_cost >= 0", "total_cost >= 1")).unwrap();
        let verdict = handle(&mut state, "verify_bundle", &tampered).expect("verify tampered");
        assert_eq!(success(&verdict), &Value::Bool(false));
    }

    #[test]
    fn violated_invariants_produce_counterexamples_not_approvals() {
        let mut state = State::new();
        let witness = handle(&mut state, "verify_invariants", &verify_request("total_cost <= 0").to_wire()).unwrap();
        assert!(matches!(witness.get("counterexamples"), Some(Value::Array(c)) if c.len() == 1));
        let bundle = handle(&mut state, "generate_bundle", &obj(vec![("witnesses", Value::Array(vec![witness]))])).unwrap();
        assert_eq!(success(&handle(&mut state, "verify_bundle", &bundle).unwrap()), &Value::Bool(false));

        let mut no_invariants = verify_request("total_cost >= 0");
        no_invariants.invariants.clear();
        assert!(handle(&mut state, "verify_invariants", &no_invariants.to_wire()).is_err());
        assert!(handle(&mut state, "generate_bundle", &obj(vec![("witnesses", Value::Array(vec![]))])).is_err());
    }

    #[test]
    fn parse_invariant_and_malformed_requests() {
        let mut state = State::new();
        let spec = "invariant cost_bound\nprecondition: budget > 0\npostcondition: spent <= budget\n";
        let parsed = handle(&mut state, "parse_invariant", &obj(vec![("spec", Value::Str(spec.to_string()))])).unwrap();
        assert_eq!(parsed, InvariantDSL::parse_invariant(spec).unwrap().to_wire());
        let twice = "invariant x\npostcondition: a\npostcondition: b\n";
        assert!(handle(&mut state, "parse_invariant", &obj(vec![("spec", Value::Str(twice.to_string()))])).is_err());

        assert!(handle(&mut state, "prove_everything", &Value::Null).unwrap_err().contains("unknown op"));
        let extra = parse(r#"{"spec":"invariant x","trusted":true}"#).unwrap();
        assert!(handle(&mut state, "parse_invariant", &extra).unwrap_err().contains("unknown field `trusted`"));
    }

    #[test]
    fn describe_lists_ops_and_wire_types() {
        let out = handle(&mut State::new(), "describe", &Value::Null).expect("describe");
        assert_eq!(out.get("layer"), Some(&Value::Str("fak".to_string())));
        let text = to_json(&out);
        assert!(text.contains("struct crate::types::ProofBundle") && text.contains("VerifyRequest"));
        assert!(text.contains("type serde_json::Value = any JSON value"));
    }

    #[test]
    fn network_round_trip_through_the_decision_interface() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let addr = listener.local_addr().expect("addr").to_string();
        let mut state = State::new();
        std::thread::spawn(move || {
            serve_on(listener, LAYER, TOKEN.to_vec(), "test".to_string(), move |op, r| handle(&mut state, op, r))
        });
        let req = verify_request("total_cost >= 0").to_wire();
        let witness = call(&addr, LAYER, TOKEN, "verify_invariants", &req).expect("verify").result;
        let bundle = call(&addr, LAYER, TOKEN, "generate_bundle", &obj(vec![("witnesses", Value::Array(vec![witness]))]))
            .expect("bundle")
            .result;
        let verdict = call(&addr, LAYER, TOKEN, "verify_bundle", &bundle).expect("verify bundle").result;
        assert_eq!(success(&verdict), &Value::Bool(true));
        let forged = call(&addr, LAYER, b"wrong-token-wrong-token-wrong-token!", "verify_bundle", &bundle);
        assert!(forged.unwrap_err().contains("unauthenticated"));
    }
}

#[cfg(test)]
mod rules_tests {
    use super::{LAYER, OPS, RULES};
    use crate::agios_wire::{call, call_in, describe, serve_on_rules, Value};
    use std::net::TcpListener;

    const TOKEN: &[u8] = b"pilot-token-0123456789abcdefghijkl";

    #[test]
    fn the_protocol_applies_this_layers_rules() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let addr = listener.local_addr().expect("addr").to_string();
        std::thread::spawn(move || {
            serve_on_rules(listener, LAYER, TOKEN.to_vec(), "epoch-a".to_string(), RULES, |op, _| match op {
                "describe" => Ok(describe(LAYER, OPS, Vec::new())),
                _ => Err(format!("unknown op `{}`", op)),
            })
        });
        let described = call(&addr, LAYER, TOKEN, "describe", &Value::Null).expect("describe").result;
        // Every decision op is one of the layer's ops, and describe lists it.
        for (op, _, _) in RULES.verdicts {
            assert!(OPS.iter().any(|(name, _, _)| name == op), "{} is not an op", op);
            assert!(described.get("verdicts").and_then(|v| v.get(op)).is_some(), "describe omits {}", op);
        }
        // The layer keeps state between calls: a request must name the epoch
        // it was made for, and one made for an earlier instance is refused.
        assert_eq!(described.get("epoch_bound"), Some(&Value::Bool(true)));
        let unnamed = call(&addr, LAYER, TOKEN, "no_such_op", &Value::Null).unwrap_err();
        assert!(unnamed.starts_with("epoch required"), "{}", unnamed);
        let stale = call_in(&addr, LAYER, TOKEN, "no_such_op", &Value::Null, "epoch-0").unwrap_err();
        assert!(stale.starts_with("layer restarted"), "{}", stale);
        let named = call_in(&addr, LAYER, TOKEN, "no_such_op", &Value::Null, "epoch-a").unwrap_err();
        assert!(named.contains("unknown op"), "{}", named);
    }
}
