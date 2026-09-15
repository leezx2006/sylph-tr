import SignatureCryptoTerms

/-!
Finite ground recipes with a conservative, executable knowledge checker.
Initial facts are an explicit snapshot, not automatically trusted network input.
Private-key availability is explicit; owner equality alone grants no key.
The target closure below is a separate constructor/destructor relation. It has
no signature-message recovery, private-key extraction, or syntax `decode` rule.
This proves neither Python refinement nor complete Tamarin trace semantics.
-/
set_option autoImplicit false

namespace SylphTRFormal.SignatureKnowledge
open SignatureCryptoTerms

inductive Step where
  | publishKey : Key → Step
  | pair : Message → Message → Step
  | first : Message → Message → Step
  | second : Message → Message → Step
  | sign : Message → Key → Step
  | encrypt : Message → Key → Step
  | decrypt : Message → Key → Step
  deriving DecidableEq

def result : Step → Message
  | .publishKey k => .pub k
  | .pair a b => .pair a b
  | .first a _ => a
  | .second _ b => b
  | .sign m k => .signed m k
  | .encrypt m k => .encrypted m k
  | .decrypt m _ => m

def enabled (known : List Message) (keys : List Key) : Step → Bool
  | .publishKey k => decide (k ∈ keys)
  | .pair a b => decide (a ∈ known) && decide (b ∈ known)
  | .first a b | .second a b => decide (.pair a b ∈ known)
  | .sign m k => decide (m ∈ known) && decide (k ∈ keys)
  | .encrypt m k => decide (m ∈ known) && decide (.pub k ∈ known)
  | .decrypt m k => decide (.encrypted m k ∈ known) && decide (k ∈ keys)

def checkProgram (known : List Message) (keys : List Key) : List Step → Bool
  | [] => true
  | s :: rest => enabled known keys s && checkProgram (result s :: known) keys rest

-- This is a syntactic accumulator. Only checkProgram=true licenses its output.
def runMessages (known : List Message) : List Step → List Message
  | [] => known
  | s :: rest => runMessages (result s :: known) rest

inductive Derives (initial : List Target) : Target → Prop where
  | given {t : Target} : t ∈ initial → Derives initial t
  | publicKey {k : Target} : Derives initial k → Derives initial (.publicKey k)
  | pair {a b : Target} : Derives initial a → Derives initial b →
      Derives initial (.binary .pair a b)
  | first {a b : Target} : Derives initial (.binary .pair a b) → Derives initial a
  | second {a b : Target} : Derives initial (.binary .pair a b) → Derives initial b
  | sign {m k : Target} : Derives initial m → Derives initial k →
      Derives initial (.binary .sign m k)
  | encrypt {m k : Target} : Derives initial m → Derives initial (.publicKey k) →
      Derives initial (.binary .aenc m (.publicKey k))
  | decrypt {m k : Target} : Derives initial (.binary .aenc m (.publicKey k)) →
      Derives initial k → Derives initial m

def encodeContext (known : List Message) (keys : List Key) : List Target :=
  known.map encode ++ keys.map Target.privateKey

theorem enabled_step_sound (known : List Message) (keys : List Key)
    (initial : List Target) (s : Step)
    (facts : ∀ m ∈ known, Derives initial (encode m))
    (privateKeys : ∀ k ∈ keys, Derives initial (.privateKey k))
    (accepted : enabled known keys s = true) :
    Derives initial (encode (result s)) := by
  cases s with
  | publishKey k =>
      simp only [enabled, decide_eq_true_eq] at accepted
      exact .publicKey (privateKeys k accepted)
  | pair a b =>
      simp only [enabled, Bool.and_eq_true, decide_eq_true_eq] at accepted
      exact .pair (facts a accepted.1) (facts b accepted.2)
  | first a b =>
      simp only [enabled, decide_eq_true_eq] at accepted
      exact .first (facts (.pair a b) accepted)
  | second a b =>
      simp only [enabled, decide_eq_true_eq] at accepted
      exact .second (facts (.pair a b) accepted)
  | sign m k =>
      simp only [enabled, Bool.and_eq_true, decide_eq_true_eq] at accepted
      exact .sign (facts m accepted.1) (privateKeys k accepted.2)
  | encrypt m k =>
      simp only [enabled, Bool.and_eq_true, decide_eq_true_eq] at accepted
      exact .encrypt (facts m accepted.1) (facts (.pub k) accepted.2)
  | decrypt m k =>
      simp only [enabled, Bool.and_eq_true, decide_eq_true_eq] at accepted
      exact .decrypt (facts (.encrypted m k) accepted.1) (privateKeys k accepted.2)

private theorem program_sound (program : List Step) (known : List Message)
    (keys : List Key) (initial : List Target)
    (facts : ∀ m ∈ known, Derives initial (encode m))
    (privateKeys : ∀ k ∈ keys, Derives initial (.privateKey k))
    (accepted : checkProgram known keys program = true) :
    ∀ m ∈ runMessages known program, Derives initial (encode m) := by
  induction program generalizing known with
  | nil => exact facts
  | cons s rest ih =>
      simp only [checkProgram, Bool.and_eq_true] at accepted
      have stepValid := enabled_step_sound known keys initial s facts privateKeys accepted.1
      apply ih (result s :: known)
      · intro m member
        rcases List.mem_cons.mp member with same | old
        · exact same ▸ stepValid
        · exact facts m old
      · exact accepted.2

-- No compiler simulation is supplied as a premise: the target derivation is
-- constructed step by step from the checked recipe and explicit input context.
theorem accepted_program_sound (known : List Message) (keys : List Key)
    (program : List Step) (accepted : checkProgram known keys program = true) :
    ∀ m ∈ runMessages known program,
      Derives (encodeContext known keys) (encode m) := by
  apply program_sound program known keys (encodeContext known keys) ?_ ?_ accepted
  · intro m member
    apply Derives.given
    exact List.mem_append_left _ (List.mem_map.mpr ⟨m, member, rfl⟩)
  · intro k member
    apply Derives.given
    exact List.mem_append_right _ (List.mem_map.mpr ⟨k, member, rfl⟩)

-- An invariant for this closure, not a general secrecy classifier. Encryption
-- is deliberately transparent here: this lemma proves signature opacity only,
-- and does not claim secrecy of ciphertext without a separate key invariant.
def hidesAtom (n : Nat) : Target → Prop
  | .atom m => m ≠ n
  | .privateKey _ | .publicKey _ => True
  | .binary .pair a b => hidesAtom n a ∧ hidesAtom n b
  | .binary .sign _ _ => True
  | .binary .aenc m _ => hidesAtom n m

theorem derivation_preserves_hidden_atom (n : Nat) (initial : List Target)
    (initialHidden : ∀ t ∈ initial, hidesAtom n t)
    (t : Target) (derived : Derives initial t) : hidesAtom n t := by
  induction derived with
  | given member => exact initialHidden _ member
  | publicKey _ _ => trivial
  | pair _ _ left right => exact ⟨left, right⟩
  | first _ pairHidden => exact pairHidden.1
  | second _ pairHidden => exact pairHidden.2
  | sign _ _ _ _ => trivial
  | encrypt _ _ messageHidden _ => exact messageHidden
  | decrypt _ _ cipherHidden _ => exact cipherHidden

theorem ordinary_signature_does_not_reveal_atom (n : Nat) (k : Key) :
    ¬ Derives [encode (.signed (.atom n) k)] (encode (.atom n)) := by
  intro derived
  have initialHidden : ∀ t ∈ [encode (.signed (.atom n) k)], hidesAtom n t := by
    intro t member
    have same := List.mem_singleton.mp member
    subst t
    trivial
  have hidden := derivation_preserves_hidden_atom n _ initialHidden _ derived
  exact hidden rfl

end SylphTRFormal.SignatureKnowledge
