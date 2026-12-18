/-
Quring NODEID single-slot dedup: Lean 4 machine-checked proof of D2 and D5.
Corresponds to Tamarin closed model qam-dedup-closed-v2-20261217.spthy lemmas:
  D5 dedup_single_slot_closed
  D2 dedup_reject_is_latest_accept_closed
and the human argument h6-human-argument-20261212.md §4.

Scope honesty: this proves the abstract single-slot state machine
(fixed key K=(session,peer), inputs = (digest, all-checks-pass?)).
It does NOT prove the full handshake model, implementation conformance,
crypto assumptions (A1/A4/A5), or whole-chain quantum resistance.
Assumptions encoded: A2 single slot, A3 check-then-record order,
A7 sequential atomic processing, A8 accept=record same step, A9 empty initial slot.
-/

namespace QuringDedup

variable {α : Type} [DecidableEq α]

/-- Adjacent elements of a list are pairwise different. -/
inductive AdjacentNe : List α → Prop
  | nil : AdjacentNe []
  | single (a : α) : AdjacentNe [a]
  | cons {a b : α} {l : List α} (h : a ≠ b) (hl : AdjacentNe (b :: l)) :
      AdjacentNe (a :: b :: l)

inductive Outcome (α : Type)
  | accept (dg : α)
  | reject (dg : α)
  | fail
deriving DecidableEq

/-- One processing step. Input: (digest, all checks pass?).
    Slot hit -> reject (no checks, slot unchanged);
    miss + checks pass -> accept and overwrite slot;
    miss + checks fail -> fail, slot unchanged. -/
def step (s : Option α) (inp : α × Bool) : Option α × Outcome α :=
  if s = some inp.1 then (s, .reject inp.1)
  else if inp.2 then (some inp.1, .accept inp.1)
  else (s, .fail)

/-- Run inputs from a starting slot, collecting accepted digests chronologically. -/
def runFrom : Option α → List α → List (α × Bool) → Option α × List α
  | s, acc, [] => (s, acc)
  | s, acc, inp :: rest =>
      match step s inp with
      | (s', .accept dg) => runFrom s' (acc ++ [dg]) rest
      | (s', _) => runFrom s' acc rest

def run (inputs : List (α × Bool)) : Option α × List α :=
  runFrom none [] inputs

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

/-- Helper: a list whose getLast? is some dg ends with dg. -/
theorem exists_append_of_getLast? {l : List α} {dg : α}
    (h : l.getLast? = some dg) : ∃ l', l = l' ++ [dg] := by
  induction l with
  | nil => simp at h
  | cons a l ih =>
    cases l with
    | nil => exact ⟨[], by simp at h ⊢; exact h.symm ▸ rfl⟩
    | cons b l =>
      have h' : (b :: l).getLast? = some dg := by
        simpa [List.getLast?_cons_cons] using h
      obtain ⟨l', hl'⟩ := ih h'
      exact ⟨a :: l', by simp [hl']⟩

/-- D2 (dedup_reject_is_latest_accept): if processing inp after `pre`
    rejects digest dg, then dg was accepted before, it is the latest
    accept before the reject, and no different digest was accepted
    after it (the accept sequence of `pre` ends with dg). -/
theorem D2_reject_is_latest (pre : List (α × Bool)) {dg : α} {ok : Bool}
    (hrej : (step (run pre).1 (dg, ok)).2 = .reject dg) :
    ∃ l, (run pre).2 = l ++ [dg] := by
  have hslot : (run pre).1 = some dg := by
    unfold step at hrej
    by_cases hhit : (run pre).1 = some dg
    · exact hhit
    · simp [hhit] at hrej
      cases ok <;> simp at hrej
  have hinv := (run_invariant pre).1
  rw [hslot] at hinv
  exact exists_append_of_getLast? hinv.symm

end QuringDedup
