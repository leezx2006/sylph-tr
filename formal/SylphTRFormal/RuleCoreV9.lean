import SylphTRFormal.SurfaceSyntaxV8
import SylphTRFormal.CanonicalTraceV4

/-! Named rule terms and sequential local bindings, interpreted independently
of the numeric execution core. This is a restricted decoded-tree connection,
not the official Tamarin parser, let semantics or MSR adequacy theorem. -/
namespace SylphTRFormal.RuleCoreV9

abbrev Env := SurfaceSyntaxV8.VarSort → String → Option MessageTheoryV4.Term
abbrev Atoms := String → Option Nat

inductive All2 (relation : α → β → Prop) : List α → List β → Prop where
  | nil : All2 relation [] []
  | cons : relation a b → All2 relation xs ys → All2 relation (a :: xs) (b :: ys)

def update (e : Env) (name : String) (value : MessageTheoryV4.Term) : Env :=
  fun sort wanted => if sort = .message ∧ wanted = name then some value else e sort wanted

def compileTerm (e : Env) (atoms : Atoms) : SurfaceSyntaxV8.Term → Option MessageTheoryV4.Term
  | .variable sort name => e sort name
  | .atom name => (atoms name).map MessageTheoryV4.Term.publicName
  | .truth => some .truth
  | .pk key => do return .pk (← compileTerm e atoms key)
  | .sign a b => do return .sign (← compileTerm e atoms a) (← compileTerm e atoms b)
  | .verify a b c => do return .verify (← compileTerm e atoms a) (← compileTerm e atoms b) (← compileTerm e atoms c)
  | .pair a b => do return .pair (← compileTerm e atoms a) (← compileTerm e atoms b)
  | .triple a b c => do return .pair (← compileTerm e atoms a) (.pair (← compileTerm e atoms b) (← compileTerm e atoms c))

/-- Dynamic meaning reads the current local environment; no compiler call. -/
inductive Eval (e : Env) (atoms : Atoms) : SurfaceSyntaxV8.Term → MessageTheoryV4.Term → Prop where
  | variable : e sort name = some value → Eval e atoms (.variable sort name) value
  | atom : atoms name = some value → Eval e atoms (.atom name) (.publicName value)
  | truth : Eval e atoms .truth .truth
  | pk : Eval e atoms a x → Eval e atoms (.pk a) (.pk x)
  | sign : Eval e atoms a x → Eval e atoms b y → Eval e atoms (.sign a b) (.sign x y)
  | verify : Eval e atoms a x → Eval e atoms b y → Eval e atoms c z → Eval e atoms (.verify a b c) (.verify x y z)
  | pair : Eval e atoms a x → Eval e atoms b y → Eval e atoms (.pair a b) (.pair x y)
  | triple : Eval e atoms a x → Eval e atoms b y → Eval e atoms c z → Eval e atoms (.triple a b c) (.pair x (.pair y z))

def instantiateEnv (ρ : Nat → MessageTheoryV4.Term) (e : Env) : Env :=
  fun sort name => (e sort name).map (MessageTheoryV4.substitute ρ)

theorem compileTerm_sound (t : SurfaceSyntaxV8.Term) (compiled : compileTerm e atoms t = some value) :
    Eval (instantiateEnv ρ e) atoms t (MessageTheoryV4.substitute ρ value) := by
  induction t generalizing value with
  | «variable» sort name =>
      exact .variable (by simpa only [instantiateEnv, compileTerm, Option.map_some] using congrArg (Option.map (MessageTheoryV4.substitute ρ)) compiled)
  | atom name =>
      cases h : atoms name <;> simp [compileTerm, h] at compiled
      next n => subst value; exact .atom h
  | truth => simp [compileTerm] at compiled; subst value; exact .truth
  | pk a ih =>
      cases ha : compileTerm e atoms a <;> simp [compileTerm, ha] at compiled
      next x => subst value; exact .pk (ih ha)
  | sign a b ia ib | pair a b ia ib =>
      cases ha : compileTerm e atoms a <;> cases hb : compileTerm e atoms b <;>
        simp [compileTerm, ha, hb] at compiled
      next x y => subst value; first | exact .sign (ia ha) (ib hb) | exact .pair (ia ha) (ib hb)
  | verify a b c ia ib ic | triple a b c ia ib ic =>
      cases ha : compileTerm e atoms a <;> cases hb : compileTerm e atoms b <;>
        cases hc : compileTerm e atoms c <;> simp [compileTerm, ha, hb, hc] at compiled
      next x y z => subst value; first | exact .verify (ia ha) (ib hb) (ic hc) | exact .triple (ia ha) (ib hb) (ic hc)

theorem eval_compile (evaluated : Eval e atoms t value) : compileTerm e atoms t = some value := by
  induction evaluated <;> simp_all [compileTerm]

theorem eval_deterministic (left : Eval e atoms t x) (right : Eval e atoms t y) : x = y :=
  Option.some.inj ((eval_compile left).symm.trans (eval_compile right))

def compileBindings (e : Env) (atoms : Atoms) : List SurfaceSyntaxV8.Binding → Option Env
  | [] => some e
  | b :: rest => do
    let value ← compileTerm e atoms b.term
    compileBindings (update e b.name value) atoms rest

inductive LetEval (atoms : Atoms) : Env → List SurfaceSyntaxV8.Binding → Env → Prop where
  | nil : LetEval atoms e [] e
  | cons : Eval e atoms b.term value → LetEval atoms (update e b.name value) rest final →
      LetEval atoms e (b :: rest) final

theorem instantiate_update : instantiateEnv ρ (update e name value) =
    update (instantiateEnv ρ e) name (MessageTheoryV4.substitute ρ value) := by
  funext sort wanted
  simp only [instantiateEnv, update]
  split <;> rfl

theorem compileBindings_sound (bs : List SurfaceSyntaxV8.Binding)
    (compiled : compileBindings e atoms bs = some final) :
    LetEval atoms (instantiateEnv ρ e) bs (instantiateEnv ρ final) := by
  induction bs generalizing e with
  | nil => simp [compileBindings] at compiled; subst final; exact .nil
  | cons b rest ih =>
      cases h : compileTerm e atoms b.term <;> simp [compileBindings, h] at compiled
      next value =>
        have tail := ih compiled
        rw [instantiate_update] at tail
        exact .cons (compileTerm_sound b.term h) tail

theorem checked_let_term (bindings : compileBindings e atoms bs = some final)
    (term : compileTerm final atoms t = some value) :
    ∃ runtime, LetEval atoms (instantiateEnv ρ e) bs runtime ∧
      Eval runtime atoms t (MessageTheoryV4.substitute ρ value) :=
  ⟨instantiateEnv ρ final, compileBindings_sound bs bindings, compileTerm_sound t term⟩

structure Variable where
  sort : SurfaceSyntaxV8.VarSort
  name : String
  binder : Nat
  deriving DecidableEq, Repr

def sortCode : SurfaceSyntaxV8.VarSort → TamSort
  | .message => .msg | .fresh => .fresh | .publicName => .pub

def baseEnv (variables : List Variable) : Env := fun sort name =>
  (variables.find? (fun v => v.sort == sort && v.name == name)).map
    (fun v => .var v.binder (sortCode v.sort))

def variablesB (variables : List Variable) : Bool := variables.all fun a => variables.all fun b =>
  decide ((a.name = b.name ↔ a.binder = b.binder) ∧ (a.name = b.name → a.sort = b.sort))

theorem variables_separated (checked : variablesB variables = true)
    (ha : a ∈ variables) (hb : b ∈ variables) :
    (a.name = b.name ↔ a.binder = b.binder) ∧ (a.name = b.name → a.sort = b.sort) :=
  of_decide_eq_true (List.all_eq_true.mp (List.all_eq_true.mp checked a ha) b hb)

def traverse (f : α → Option β) : List α → Option (List β)
  | [] => some []
  | x :: xs => do return (← f x) :: (← traverse f xs)

abbrev Signatures := String → Option TamFactSig
def kindOf (name : String) : FactKind :=
  if name = "Fr" then .fresh else if name = "In" then .input else if name = "Out" then .output else .ordinary

def compileFact (e : Env) (atoms : Atoms) (signatures : Signatures)
    (f : SurfaceSyntaxV8.Fact) : Option (CanonicalTraceV4.Fact MessageTheoryV4.Term) := do
  let signature ← signatures f.name
  if signature.arity != f.arguments.length || signature.persistent != f.persistent || signature.kind != kindOf f.name then none else
    return ⟨signature, ← traverse (compileTerm e atoms) f.arguments⟩

inductive FactEval (e : Env) (atoms : Atoms) (signatures : Signatures) :
    SurfaceSyntaxV8.Fact → CanonicalTraceV4.Fact MessageTheoryV4.Term → Prop where
  | fact (name : signatures f.name = some sig)
      (arity : sig.arity = f.arguments.length) (persistence : sig.persistent = f.persistent)
      (kind : sig.kind = kindOf f.name) (values : All2 (Eval e atoms) f.arguments args) :
      FactEval e atoms signatures f ⟨sig, args⟩

theorem traverse_sound (f : α → Option β) (relation : α → γ → Prop) (g : β → γ)
    (sound : ∀ a b, f a = some b → relation a (g b))
    (compiled : traverse f xs = some ys) : All2 relation xs (ys.map g) := by
  induction xs generalizing ys with
  | nil => simp [traverse] at compiled; subst ys; exact .nil
  | cons x xs ih =>
      cases hx : f x <;> cases ht : traverse f xs <;> simp [traverse, hx, ht] at compiled
      next y tail => subst ys; exact .cons (sound x y hx) (ih ht)

theorem compileFact_sound (compiled : compileFact e atoms signatures f = some value) :
    FactEval (instantiateEnv ρ e) atoms signatures f
      (CanonicalTraceV4.mapFact (MessageTheoryV4.substitute ρ) value) := by
  unfold compileFact at compiled
  cases hs : signatures f.name <;> simp [hs] at compiled
  next sig =>
    obtain ⟨valid, compiled⟩ := compiled
    cases ht : traverse (compileTerm e atoms) f.arguments <;> simp [ht] at compiled
    next args =>
      subst value
      exact .fact hs valid.1.1 valid.1.2 valid.2
        (traverse_sound _ _ _ (fun t v h => compileTerm_sound t h) ht)

structure Image where
  premises : List (CanonicalTraceV4.Fact MessageTheoryV4.Term)
  actions : List (CanonicalTraceV4.Fact MessageTheoryV4.Term)
  conclusions : List (CanonicalTraceV4.Fact MessageTheoryV4.Term)
  deriving DecidableEq, Repr

def mapImage (f : MessageTheoryV4.Term → MessageTheoryV4.Term) (image : Image) : Image :=
  ⟨image.premises.map (CanonicalTraceV4.mapFact f), image.actions.map (CanonicalTraceV4.mapFact f),
    image.conclusions.map (CanonicalTraceV4.mapFact f)⟩

def compileImage (e : Env) (atoms : Atoms) (signatures : Signatures)
    (rule : SurfaceSyntaxV8.Rule) : Option Image := do
  let final ← compileBindings e atoms rule.bindings
  return ⟨← traverse (compileFact final atoms signatures) rule.premises,
    ← traverse (compileFact final atoms signatures) rule.actions,
    ← traverse (compileFact final atoms signatures) rule.conclusions⟩

/-- Full ordered fact occurrence meaning; includes unused local computations.
The state transition classification is a separate explicit check below. -/
def RuleMeaning (e : Env) (atoms : Atoms) (signatures : Signatures)
    (rule : SurfaceSyntaxV8.Rule) (image : Image) : Prop :=
  ∃ final, LetEval atoms e rule.bindings final ∧
    All2 (FactEval final atoms signatures) rule.premises image.premises ∧
    All2 (FactEval final atoms signatures) rule.actions image.actions ∧
    All2 (FactEval final atoms signatures) rule.conclusions image.conclusions

theorem compileImage_sound (compiled : compileImage e atoms signatures rule = some image) :
    RuleMeaning (instantiateEnv ρ e) atoms signatures rule (mapImage (MessageTheoryV4.substitute ρ) image) := by
  unfold compileImage at compiled
  cases hb : compileBindings e atoms rule.bindings <;> simp [hb] at compiled
  next final =>
    cases hp : traverse (compileFact final atoms signatures) rule.premises <;>
      cases ha : traverse (compileFact final atoms signatures) rule.actions <;>
      cases hc : traverse (compileFact final atoms signatures) rule.conclusions <;>
      simp [hp, ha, hc] at compiled
    next pre act post =>
      subst image
      exact ⟨instantiateEnv ρ final, compileBindings_sound _ hb,
        traverse_sound _ _ _ (fun _ _ h => compileFact_sound h) hp,
        traverse_sound _ _ _ (fun _ _ h => compileFact_sound h) ha,
        traverse_sound _ _ _ (fun _ _ h => compileFact_sound h) hc⟩

abbrev Core := CanonicalTraceV4.Rule MessageTheoryV4.Term
abbrev CoreFact := CanonicalTraceV4.Fact MessageTheoryV4.Term

def emptyCore (id : Nat) : Core := ⟨id, [], [], [], [], [], [], [], [], []⟩

/-- Every occurrence is assigned exactly once. Eq additionally supplies its
guard, retaining the original event. No restriction is invented here. -/
def addFact (eq : TamFactSig) (position : RulePosition) (r : Core) (f : CoreFact) : Option Core :=
  match f.signature.kind, position, f.arguments with
  | .fresh, .premise, [.var binder .fresh] =>
      if f.signature.persistent then none else some {r with freshBinders := r.freshBinders ++ [binder]}
  | .input, .premise, [term] =>
      if f.signature.persistent then none else some {r with inputs := r.inputs ++ [term]}
  | .output, .conclusion, [term] =>
      if f.signature.persistent then none else some {r with outputs := r.outputs ++ [term]}
  | .ordinary, .action, _ =>
      if f.signature.persistent then none else
      if f.signature = eq then match f.arguments with
        | [a, b] => some {r with events := r.events ++ [f], equalities := r.equalities ++ [(a, b)]}
        | _ => none
      else some {r with events := r.events ++ [f]}
  | .ordinary, .premise, _ => some (if f.signature.persistent then
      {r with persistentPremises := r.persistentPremises ++ [f]} else {r with linearPremises := r.linearPremises ++ [f]})
  | .ordinary, .conclusion, _ => some (if f.signature.persistent then
      {r with persistentConclusions := r.persistentConclusions ++ [f]} else {r with linearConclusions := r.linearConclusions ++ [f]})
  | _, _, _ => none

def addFacts (eq : TamFactSig) (position : RulePosition) (core : Core) : List CoreFact → Option Core
  | [] => some core
  | head :: rest => do addFacts eq position (← addFact eq position core head) rest

def project (id : Nat) (eq : TamFactSig) (image : Image) : Option Core := do
  let pre ← addFacts eq .premise (emptyCore id) image.premises
  let act ← addFacts eq .action pre image.actions
  addFacts eq .conclusion act image.conclusions

/-- Component multisets, not equality of raw event-list order or a run theorem.
The existing core intentionally orders event batches canonically. -/
def CoreEquivalent (a b : CanonicalTraceV4.Rule α) : Prop :=
  a.ruleId = b.ruleId ∧ a.linearPremises.Perm b.linearPremises ∧
  a.persistentPremises.Perm b.persistentPremises ∧ a.linearConclusions.Perm b.linearConclusions ∧
  a.persistentConclusions.Perm b.persistentConclusions ∧ a.events.Perm b.events ∧
  a.freshBinders.Perm b.freshBinders ∧ a.inputs.Perm b.inputs ∧ a.outputs.Perm b.outputs ∧
  a.equalities.Perm b.equalities

instance [DecidableEq α] (a b : CanonicalTraceV4.Rule α) : Decidable (CoreEquivalent a b) := by
  unfold CoreEquivalent
  infer_instance

theorem equivalent_map {a b : CanonicalTraceV4.Rule α} (h : CoreEquivalent a b) (f : α → β) :
    CoreEquivalent (CanonicalTraceV4.mapRule f a) (CanonicalTraceV4.mapRule f b) :=
  ⟨h.1, h.2.1.map _, h.2.2.1.map _, h.2.2.2.1.map _, h.2.2.2.2.1.map _,
    h.2.2.2.2.2.1.map _, h.2.2.2.2.2.2.1, h.2.2.2.2.2.2.2.1.map _,
    h.2.2.2.2.2.2.2.2.1.map _, h.2.2.2.2.2.2.2.2.2.map _⟩

def checkB (variables : List Variable) (atoms : Atoms) (signatures : Signatures)
    (rule : SurfaceSyntaxV8.Rule) (image : Image) (actual : Core) : Bool :=
  variablesB variables && decide (compileImage (baseEnv variables) atoms signatures rule = some image) &&
    match signatures "Eq", project actual.ruleId ((signatures "Eq").getD ⟨0, 0, false, .ordinary⟩) image with
    | some eq, some projected => decide (eq.arity = 2 ∧ eq.persistent = false ∧ eq.kind = .ordinary) &&
        decide (CoreEquivalent projected actual) && decide projected.freshBinders.Nodup
    | _, _ => false

theorem checked_rule_meaning (checked : checkB variables atoms signatures rule image actual = true)
    (ρ : Nat → MessageTheoryV4.Term) :
    RuleMeaning (instantiateEnv ρ (baseEnv variables)) atoms signatures rule
      (mapImage (MessageTheoryV4.substitute ρ) image) := by
  unfold checkB at checked
  simp only [Bool.and_eq_true, decide_eq_true_eq] at checked
  exact compileImage_sound checked.1.2

theorem checked_core_components (checked : checkB variables atoms signatures rule image actual = true)
    (f : MessageTheoryV4.Term → MessageTheoryV4.Term) :
    ∃ eq projected, signatures "Eq" = some eq ∧ project actual.ruleId eq image = some projected ∧
      CoreEquivalent (CanonicalTraceV4.mapRule f projected) (CanonicalTraceV4.mapRule f actual) := by
  unfold checkB at checked
  cases he : signatures "Eq" <;> simp [he] at checked
  next eq =>
    cases hp : project actual.ruleId eq image <;> simp [hp] at checked
    next projected => exact ⟨eq, projected, rfl, hp, equivalent_map checked.2.1.2 f⟩

end SylphTRFormal.RuleCoreV9
