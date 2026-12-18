/-
Quring H6 decomposition, layer 2: multi-key slots + fixed-binding corollary.
Extends QuringDedup.lean (D2/D5 single-key). This file is standalone:
it re-states the single-key step/run and proves
  (1) keyed run projection: accepts for key k in a multi-key run equal
      accepts of the single-key run on inputs filtered to k;
  (2) H6 corollary: for fixed key K=(session,peer) and fixed transcript
      hash th (binding assumption A6, stated as hypothesis, not proved),
      two accepts of same digest have a different-digest accept between.
Honesty: th-binding / TLS authentication / crypto (A1/A4/A5/A6) are
hypotheses here; full Tamarin H6 and implementation code are NOT proved
by this file. Implementation conformance is tested separately
(exhaustive differential tests), which is testing, not proof.
-/

namespace QuringH6

variable {α κ : Type} [DecidableEq α] [DecidableEq κ]

inductive Outcome (α : Type)
  | accept (dg : α) | reject (dg : α) | fail
deriving DecidableEq

def step (s : Option α) (inp : α × Bool) : Option α × Outcome α :=
  if s = some inp.1 then (s, .reject inp.1)
  else if inp.2 then (some inp.1, .accept inp.1)
  else (s, .fail)

def runFrom : Option α → List α → List (α × Bool) → Option α × List α
  | s, acc, [] => (s, acc)
  | s, acc, inp :: rest =>
      match step s inp with
      | (s', .accept dg) => runFrom s' (acc ++ [dg]) rest
      | (s', _) => runFrom s' acc rest

def run (inputs : List (α × Bool)) : Option α × List α :=
  runFrom none [] inputs

/-- Keyed slots as a function; update one key. -/
def upd (slots : κ → Option α) (k : κ) (v : Option α) : κ → Option α :=
  fun k' => if k' = k then v else slots k'

/-- Multi-key run: inputs (key, digest, ok); collects (key,digest) accepts. -/
def krunFrom : (κ → Option α) → List (κ × α) → List (κ × α × Bool) →
    (κ → Option α) × List (κ × α)
  | slots, acc, [] => (slots, acc)
  | slots, acc, (k, dg, ok) :: rest =>
      match step (slots k) (dg, ok) with
      | (s', .accept dg') => krunFrom (upd slots k s') (acc ++ [(k, dg')]) rest
      | (s', _) => krunFrom (upd slots k s') acc rest

def krun (inputs : List (κ × α × Bool)) : (κ → Option α) × List (κ × α) :=
  krunFrom (fun _ => none) [] inputs

/-- Inputs filtered to one key, as single-key inputs. -/
def filt (k : κ) : List (κ × α × Bool) → List (α × Bool)
  | [] => []
  | (k', dg, ok) :: rest => if k' = k then (dg, ok) :: filt k rest else filt k rest

theorem upd_self (slots : κ → Option α) (k : κ) (v : Option α) :
    upd slots k v k = v := by simp [upd]

theorem upd_other (slots : κ → Option α) {k k' : κ} (h : k' ≠ k) (v : Option α) :
    upd slots k v k' = slots k' := by simp [upd, h]

/-- Projection: per-key slot and per-key accept list of the keyed run
    equal the single-key run on filtered inputs. Generalized over
    starting slots/accumulators that agree on key k. -/
theorem krunFrom_projection (k : κ) (slots : κ → Option α) (s : Option α)
    (kacc : List (κ × α)) (acc : List α) (inputs : List (κ × α × Bool))
    (hslot : slots k = s)
    (hacc : (kacc.filter (fun p => p.1 = k)).map Prod.snd = acc) :
    (krunFrom slots kacc inputs).1 k = (runFrom s acc (filt k inputs)).1
    ∧ ((krunFrom slots kacc inputs).2.filter (fun p => p.1 = k)).map Prod.snd
        = (runFrom s acc (filt k inputs)).2 := by
  induction inputs generalizing slots s kacc acc with
  | nil => exact ⟨hslot, hacc⟩
  | cons inp rest ih =>
    obtain ⟨k', dg, ok⟩ := inp
    by_cases hk : k' = k
    · subst hk
      simp only [krunFrom, filt, ↓reduceIte]
      -- step on slots k = step on s
      rw [hslot]
      cases hstep : step s (dg, ok) with
      | mk s' out =>
        cases out with
        | accept dg' =>
          simp only [runFrom]
          rw [hstep]
          apply ih
          · rw [upd_self]
          · simp [List.filter_append, hacc]
        | reject dg' =>
          simp only [runFrom]
          rw [hstep]
          apply ih
          · rw [upd_self]
          · exact hacc
        | fail =>
          simp only [runFrom]
          rw [hstep]
          apply ih
          · rw [upd_self]
          · exact hacc
    · simp only [krunFrom, filt, if_neg hk]
      cases hstep : step (slots k') (dg, ok) with
      | mk s' out =>
        cases out with
        | accept dg' =>
          apply ih
          · rw [upd_other slots (Ne.symm hk)]; exact hslot
          · simp [List.filter_append, hk, hacc]
        | reject dg' =>
          apply ih
          · rw [upd_other slots (Ne.symm hk)]; exact hslot
          · exact hacc
        | fail =>
          apply ih
          · rw [upd_other slots (Ne.symm hk)]; exact hslot
          · exact hacc

theorem krun_projection (k : κ) (inputs : List (κ × α × Bool)) :
    (krun inputs).1 k = (run (filt k inputs)).1
    ∧ ((krun inputs).2.filter (fun p => p.1 = k)).map Prod.snd
        = (run (filt k inputs)).2 :=
  krunFrom_projection k _ _ _ _ inputs rfl rfl

/-- Adjacent elements of a list are pairwise different. -/
inductive AdjacentNe : List α → Prop
  | nil : AdjacentNe []
  | single (a : α) : AdjacentNe [a]
  | cons {a b : α} {l : List α} (h : a ≠ b) (hl : AdjacentNe (b :: l)) :
      AdjacentNe (a :: b :: l)




/-- AdjacentNe is preserved by appending an element different from the last. -/
theorem AdjacentNe.append_single {l : List α} {dg : α}
    (hl : AdjacentNe l)
    (h : ∀ x, l.getLast? = some x → x ≠ dg) :
    AdjacentNe (l ++ [dg]) := by
  induction l with
  | nil => exact AdjacentNe.single dg
  | cons a l ih =>
    cases l with
    | nil =>
      have ha : a ≠ dg := h a rfl
      exact AdjacentNe.cons ha (AdjacentNe.single dg)
    | cons b l =>
      cases hl with
      | cons hab hl' =>
        have h' : ∀ x, (b :: l).getLast? = some x → x ≠ dg := by
          intro x hx
          apply h
          simp [List.getLast?_cons_cons] at hx ⊢
          exact hx
        have := ih hl' h'
        simp only [List.cons_append]
        exact AdjacentNe.cons hab this

/-- Core invariant: slot = last accepted digest (none iff no accepts yet),
    and the accept sequence has adjacent-distinct digests. -/
theorem runFrom_invariant (s : Option α) (acc : List α) (inputs : List (α × Bool))
    (hslot : s = acc.getLast?) (hadj : AdjacentNe acc) :
    (runFrom s acc inputs).1 = (runFrom s acc inputs).2.getLast?
    ∧ AdjacentNe (runFrom s acc inputs).2 := by
  induction inputs generalizing s acc with
  | nil => exact ⟨hslot, hadj⟩
  | cons inp rest ih =>
    simp only [runFrom]
    unfold step
    by_cases hhit : s = some inp.1
    · simp [hhit]
      subst hhit
      exact ih _ acc hslot hadj
    · by_cases hok : inp.2 = true
      · simp [hhit, hok]
        apply ih
        · simp
        · apply AdjacentNe.append_single hadj
          intro x hx hEq
          apply hhit
          rw [hslot, hx, ← hEq]
      · have : inp.2 = false := by cases h : inp.2 with
          | false => rfl
          | true => exact absurd h hok
        simp [hhit, this]
        exact ih s acc hslot hadj

theorem run_invariant (inputs : List (α × Bool)) :
    (run inputs).1 = (run inputs).2.getLast?
    ∧ AdjacentNe (run inputs).2 :=
  runFrom_invariant none [] inputs rfl AdjacentNe.nil

/-- AdjacentNe implies consecutive indices differ. -/
theorem AdjacentNe.getElem?_ne {l : List α} (hl : AdjacentNe l)
    {i : Nat} {a b : α} (ha : l[i]? = some a) (hb : l[i + 1]? = some b) :
    a ≠ b := by
  induction l generalizing i with
  | nil => simp at ha
  | cons x l ih =>
    cases l with
    | nil =>
      cases i with
      | zero => simp at hb
      | succ i => simp at ha
    | cons y l =>
      cases hl with
      | cons hxy hl' =>
        cases i with
        | zero =>
          simp at ha hb
          rw [← ha, ← hb]; exact hxy
        | succ i =>
          simp at ha hb
          exact ih hl' ha hb

/-- D5 (dedup_single_slot): between two accepts of the same digest
    there is an accept of a different digest.
    Stated over the chronological accept sequence of any run. -/
theorem D5_single_slot (inputs : List (α × Bool)) {dg : α} {i j : Nat}
    (hij : i < j)
    (hi : (run inputs).2[i]? = some dg)
    (hj : (run inputs).2[j]? = some dg) :
    ∃ k dg2, i < k ∧ k < j ∧ (run inputs).2[k]? = some dg2 ∧ dg2 ≠ dg := by
  have hadj := (run_invariant inputs).2
  -- j ≥ 1 since i < j; take k = j - 1
  obtain ⟨j', rfl⟩ : ∃ j', j = j' + 1 := ⟨j - 1, by omega⟩
  -- element at j' exists (index j'+1 exists, list getElem? prefix property)
  have hlen : j' + 1 < (run inputs).2.length := by
    rcases Nat.lt_or_ge (j' + 1) (run inputs).2.length with h | h
    · exact h
    · rw [List.getElem?_eq_none_iff.mpr h] at hj
      cases hj
  obtain ⟨dg2, hdg2⟩ : ∃ dg2, (run inputs).2[j']? = some dg2 :=
    ⟨(run inputs).2[j']'(by omega), List.getElem?_eq_getElem _⟩
  have hne : dg2 ≠ dg := hadj.getElem?_ne hdg2 hj
  refine ⟨j', dg2, ?_, by omega, hdg2, hne⟩
  rcases Nat.lt_or_ge i j' with h | h
  · exact h
  · have hEq : i = j' := by omega
    subst hEq
    rw [hi] at hdg2
    injection hdg2 with hEq2
    exact absurd hEq2.symm hne


/-- H6 corollary (fixed key K, fixed th by hypothesis A6):
    in the multi-key run, two accepts of dg under key K have a
    different-digest accept under K between them (indices in K's
    projected accept sequence). th does not appear: binding of every
    accept under K to the same th is assumption A6, not proved here. -/
theorem H6_fixed_key (inputs : List (κ × α × Bool)) (k : κ)
    {dg : α} {i j : Nat} (hij : i < j)
    (hi : (run (filt k inputs)).2[i]? = some dg)
    (hj : (run (filt k inputs)).2[j]? = some dg) :
    ∃ m dg2, i < m ∧ m < j ∧ (run (filt k inputs)).2[m]? = some dg2 ∧ dg2 ≠ dg :=
  D5_single_slot (filt k inputs) hij hi hj

#print axioms krun_projection
#print axioms H6_fixed_key

end QuringH6
