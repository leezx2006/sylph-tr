import SylphTRFormal.SemanticActionConstruction

namespace SylphTRFormal.SemanticActionConstruction.Tests

-- Break caught: scope binding must succeed without minting a verified capability.
example : (runAction {} (.fresh "n")).map (fun s => (s.scope, s.verified)) =
    .ok (["n"], []) := by rfl

-- Break caught: a value's Verified shape on the network must not authorize a guard.
example : (runActions {sent := ["wire"]}
    [.receive "wire" ["claimed_verified"], .emit [] ["claimed_verified"]]) =
    .error "event.commit_before_verification" := by rfl

-- Break caught: unbound inputs cannot construct outputs.
example : runAction {} (.construct "t" ["missing"]) =
    .error "scope.unbound_value" := by rfl

-- Break caught: created linear state cannot be consumed in the same transition.
example : runActions {} [.create "pending" [] [] false false,
    .consume "pending" [] [] false] =
    .error "lifecycle.same_transition_linear_state" := by rfl

-- Break caught: consuming a linear state removes its availability.
example : runActions {available := ["pending"]}
    [.consume "pending" [] [] false, .consume "pending" [] [] false] =
    .error "lifecycle.state_unavailable" := by rfl

-- Break caught: scope alone cannot write a Verified-shaped field to a host state.
example : runAction {scope := ["fake"]}
    (.create "saved" ["fake"] ["fake"] false false) =
    .error "capability.unverified_state_write" := by rfl

-- Break caught: Python checks each field's scope and then evidence in order.
-- A first in-scope unverified field wins over a later out-of-scope field.
example : runAction {scope := ["verified_auth"]}
    (.create "pending" ["verified_auth", "challenge"] ["verified_auth"] false false) =
    .error "capability.unverified_state_write" := by rfl

-- Break caught: verified evidence survives a host continuation but not a local reset.
example : (runActions {scope := ["m", "sig"]}
    [.verify "v" ["m", "sig"], .create "saved" ["v"] ["v"] false false,
     .enter [], .consume "saved" ["v"] ["v"] false, .emit ["v"] ["v"],
     .terminate]).map (fun s => (s.verified, s.available, s.sawTerminal)) =
    .ok (["v"], [], true) := by rfl

-- Break caught: reset must discard a previous step's local capability.
example : runActions {scope := ["m", "sig"]}
    [.verify "v" ["m", "sig"], .enter ["v"], .emit [] ["v"]] =
    .error "event.commit_before_verification" := by rfl

-- Boundary witness: an explicitly supplied host state restores its fields.
-- This arbitrary snapshot is NOT claimed reachable from a validated Python
-- environment: initial Verified fields are prohibited there. Matching schemas
-- and the history of the state belong to the environment/history bridge.
example : (runAction {available := ["saved"]}
    (.read "saved" ["v"] ["v"] true)).map
    (fun s => (s.scope, s.verified, s.available)) =
    .ok (["v"], ["v"], ["saved"]) := by rfl

-- Break caught: a local verification must have actual in-scope operands.
example : runAction {} (.verify "v" ["m", "sig"]) =
    .error "scope.unbound_value" := by rfl

-- Break caught: a completed plan cannot leave an available linear state.
example : finish ["pending"] {available := ["pending"], sawTerminal := true} =
    .error "lifecycle.unconsumed_linear_state" := by rfl

-- Break caught: recreation does not erase the global consume multiplicity.
example : finish ["pending"] {consumed := ["pending", "pending"], sawTerminal := true} =
    .error "lifecycle.linear_state_reused" := by rfl

-- Break caught: absence of outstanding states alone is not completion.
example : finish [] {} = .error "lifecycle.no_terminal_transition" := by rfl

-- Break caught: persistent state may remain available at completion.
example : (finish [] {available := ["persistent"], sawTerminal := true}).map
    (fun s => s.available) = .ok ["persistent"] := by rfl

-- Break caught: a terminal marker closes only its local step, until enter.
example : runActions {} [.terminate, .fresh "n"] =
    .error "lifecycle.after_terminate" := by rfl

-- Shape protection ensures arbitrary projection records cannot make verified
-- exceed scope by requesting restoration of a non-field.
example : runAction {available := ["saved"]} (.read "saved" [] ["v"] true) =
    .error "projection.evidence_fields_not_in_state" := by rfl

-- The concrete replay is connected to the existing generic Runs relation.
example : SylphTRFormal.Runs step {} [.fresh "n"]
    {scope := ["n"], boundHere := ["n"]} :=
  runActions_iff_runs.mp rfl

end SylphTRFormal.SemanticActionConstruction.Tests
