"""Does this match what you're seeing?  —  sf-smartdelegate symptom reproduction.

    python -m pytest tests/test_symptoms.py -q
    python tests/test_symptoms.py

Uses the real public API on small example inputs you can edit to match your own case.
"""
import sf_smartdelegate.cedar as ced

def _env():
    return ced.Env(ced.Entity("User","alice"), ced.Entity("Action","delete"),
                   ced.Entity("Resource","prod-db"), {}, ced.Store([]))

def check_symptom_no_rule_means_deny_not_allow():
    """SYMPTOM: access is allow-by-default; if no rule says no, it happens."""
    d = ced.is_authorized({}, _env())
    assert d["decision"] == "deny"
    return d

def check_symptom_explicit_permit_is_required():
    """SYMPTOM: you cannot express who-may-do-what as code."""
    permit = ced.Policy("p1", {"effect":"permit","principal":{"op":"All"},
                               "action":{"op":"All"},"resource":{"op":"All"},"conditions":[]})
    d = ced.is_authorized({"p1": permit}, _env())
    assert d["decision"] == "allow" and "p1" in d["reasons"]
    return d


# --- pytest entry points (assertions live in the check_* functions above) ---
def test_symptom_no_rule_means_deny_not_allow():
    check_symptom_no_rule_means_deny_not_allow()
def test_symptom_explicit_permit_is_required():
    check_symptom_explicit_permit_is_required()


if __name__ == "__main__":
    print("=" * 72)
    print("sf-smartdelegate — do these symptoms match yours?")
    print("=" * 72)
    d = check_symptom_no_rule_means_deny_not_allow()
    print("\n[1] 'Allow-by-default: if no rule says no, it happens.'")
    print(f"    is_authorized(no policies) -> {d['decision']!r}  -> DENY by default")
    a = check_symptom_explicit_permit_is_required()
    print("\n[2] 'Who-may-do-what is not expressed as code.'")
    print(f"    with an explicit permit policy -> {a['decision']!r} because {a['reasons']}  -> authorized only on a rule")
    print("\nEdit the inputs above to match your own case and re-run.")
    print("ALL CHECKS PASSED - demonstrated on these example inputs.")
    print("(The control fired on these cases; engineering validity, not a field-efficacy claim.)")
