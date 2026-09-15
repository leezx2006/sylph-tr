namespace SylphTRFormal

/-! A finite core language for the Paper B metatheory. -/

inductive Ty where
  | nonce
  | agent
  | key
  | message
  | pair (left right : Ty)
  | digest (body : Ty)
  deriving DecidableEq, Repr

abbrev Var := Nat
abbrev Const := Nat
abbrev Env := Var → Option Ty

inductive Term where
  | var (name : Var)
  | const (name : Const) (ty : Ty)
  | pair (left right : Term)
  | hash (body : Term)
  deriving DecidableEq, Repr

def Term.rename (f : Var → Var) : Term → Term
  | .var x => .var (f x)
  | .const c ty => .const c ty
  | .pair left right => .pair (left.rename f) (right.rename f)
  | .hash body => .hash (body.rename f)

structure AlphaRenaming where
  toFun : Var → Var
  invFun : Var → Var
  leftInv : ∀ x, invFun (toFun x) = x
  rightInv : ∀ x, toFun (invFun x) = x

def AlphaRenaming.symm (r : AlphaRenaming) : AlphaRenaming where
  toFun := r.invFun
  invFun := r.toFun
  leftInv := r.rightInv
  rightInv := r.leftInv

def renameEnv (r : AlphaRenaming) (env : Env) : Env :=
  fun x => env (r.invFun x)

inductive HasType (env : Env) : Term → Ty → Prop where
  | var (h : env x = some ty) : HasType env (.var x) ty
  | const : HasType env (.const name ty) ty
  | pair
      (hl : HasType env left leftTy)
      (hr : HasType env right rightTy) :
      HasType env (.pair left right) (.pair leftTy rightTy)
  | hash (h : HasType env body bodyTy) :
      HasType env (.hash body) (.digest bodyTy)

theorem Term.rename_id (term : Term) : term.rename id = term := by
  induction term <;> simp_all [Term.rename]

theorem Term.rename_comp (term : Term) (f g : Var → Var) :
    (term.rename f).rename g = term.rename (g ∘ f) := by
  induction term <;> simp_all [Term.rename, Function.comp_apply]

theorem Term.rename_inverse (r : AlphaRenaming) (term : Term) :
    (term.rename r.toFun).rename r.invFun = term := by
  rw [Term.rename_comp]
  have h : r.invFun ∘ r.toFun = id := by
    funext x
    exact r.leftInv x
  rw [h, Term.rename_id]

theorem renameEnv_apply (r : AlphaRenaming) (env : Env) (x : Var) :
    renameEnv r env (r.toFun x) = env x := by
  unfold renameEnv
  rw [r.leftInv]

theorem HasType.rename (r : AlphaRenaming) (h : HasType env term ty) :
    HasType (renameEnv r env) (term.rename r.toFun) ty := by
  induction h with
  | @var x ty hvar =>
      apply HasType.var
      exact (renameEnv_apply r env x).trans hvar
  | const => exact HasType.const
  | pair _ _ ihl ihr => exact HasType.pair ihl ihr
  | hash _ ih => exact HasType.hash ih

theorem renameEnv_inverse (r : AlphaRenaming) (env : Env) :
    renameEnv r.symm (renameEnv r env) = env := by
  funext x
  unfold renameEnv AlphaRenaming.symm
  rw [r.leftInv]

theorem alpha_typing_invariance (r : AlphaRenaming) :
    HasType env term ty ↔
      HasType (renameEnv r env) (term.rename r.toFun) ty := by
  constructor
  · exact HasType.rename r
  · intro h
    have restored := HasType.rename r.symm h
    rw [renameEnv_inverse] at restored
    change HasType env ((term.rename r.toFun).rename r.invFun) ty at restored
    rw [Term.rename_inverse] at restored
    exact restored

structure StateField where
  binder : Var
  ty : Ty
  deriving DecidableEq, Repr

structure StateFact where
  stateId : Nat
  fields : List StateField
  deriving DecidableEq, Repr

def StateField.rename (r : AlphaRenaming) (field : StateField) : StateField :=
  { field with binder := r.toFun field.binder }

def StateFact.rename (r : AlphaRenaming) (fact : StateFact) : StateFact :=
  { fact with fields := fact.fields.map (StateField.rename r) }

def StateFact.interface (fact : StateFact) : Nat × List Ty :=
  (fact.stateId, fact.fields.map StateField.ty)

theorem state_interface_alpha_invariance (r : AlphaRenaming) (fact : StateFact) :
    (fact.rename r).interface = fact.interface := by
  simp [StateFact.rename, StateFact.interface, StateField.rename]

structure StateDecl where
  owner : Nat
  accessRoles : List Nat
  persistent : Bool
  terminal : Bool
  deriving DecidableEq, Repr

def StateDecl.mayAccess (decl : StateDecl) (role : Nat) : Prop :=
  role = decl.owner ∨ role ∈ decl.accessRoles

theorem owner_may_access (decl : StateDecl) : decl.mayAccess decl.owner := by
  exact Or.inl rfl

theorem explicit_state_access_safety (decl : StateDecl) (role : Nat)
    (h : decl.mayAccess role) :
    role = decl.owner ∨ role ∈ decl.accessRoles := h

abbrev OrderedSubsequence {alpha : Type} (focused honest : List alpha) : Prop :=
  focused.Sublist honest

theorem ordered_subsequence_trans
    (huv : OrderedSubsequence u v)
    (hvh : OrderedSubsequence v honest) :
    OrderedSubsequence u honest :=
  huv.trans hvh

end SylphTRFormal
