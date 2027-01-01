# sf-smartdelegate — deny-by-default authorization for AI agents (Cedar policies + human approval)

**Decide what an agent may do with a real policy engine — deny by default, require approval for the rest.**

```
pip install sf-smartdelegate        # one command · imports out of the box
```

Keywords: agent authorization · Cedar policy · deny by default · least privilege · human approval workflow · non-human identity · delegated access · policy decision point.

🏛 **Maps to:** NIST AC-3/AC-6 · ISO 27001 A.5.15–5.18 · EU AI Act Art.14 — supporting technical controls + audit evidence, **not** a compliance product (see COMPLIANCE-CROSSWALK.md; not legal advice).

---

<!-- smarttasks-stackmap -->
## ðŸ§± Where this fits in the stack

Position of **sf-smartdelegate** in the SmartTasks / IAIso dependency graph, derived from the repos' own manifests. Full map: [dependency & link matrix](https://github.com/SmartTasksOrg/IAISO/blob/main/IAIso/DEPENDENCY_MATRIX.md).

**Supporting repos it depends on (upstream):** none declared â€” this repo stands alone at the base of its chain.

**Dependent repos that build on it (downstream):** none declared yet.

```mermaid
flowchart TD
  sf_smartdelegate([sf-smartdelegate]):::self
  fam([SmartTasks / IAIso family]) -.composes with.- sf_smartdelegate
  classDef self fill:#0b6,stroke:#073,color:#fff;
```
<!-- /smarttasks-stackmap -->

## 🔎 Symptoms you may be seeing

- Agents have **over-broad authority** because there's no real policy decision point.
- Access is **allow-by-default** — if no rule says no, it happens.
- There's **no human-approval step** for sensitive agent actions.
- You can't **express or audit** who-may-do-what as code.

## 👥 Who this is for

IAM and platform teams putting a real, auditable authorization layer in front of agent actions.

## ⚠️  The problem

An agent with ambient authority does whatever its prompt leads to. A policy decision point that denies by default — and asks a human for the sensitive cases — is the difference between delegation and abdication.

## 🔥  The risk

| if this happens … | area | unchecked |
|---|---|:--:|
| no rule → it happens | deny-by-default | ✕ allow-by-default |
| over-broad authority | least privilege | ✕ ambient |
| sensitive action, no approval | human-in-the-loop | ✕ auto |

## ✅  The solution

```python
from sf_smartdelegate.cedar import is_authorized, Policy, Entity, Env, Store
env = Env(Entity("User","alice"), Entity("Action","delete"),
          Entity("Resource","prod-db"), {}, Store([]))
is_authorized({}, env)      # -> {'decision': 'deny'}  (deny by default)
```

## 🔌  Snaps into your stack

| you have | the one line |
|---|---|
| a request (principal/action/resource) | `Env(...)` + `is_authorized(policies, env)` |
| policies as code | `Policy(pid, est)` (Cedar) |
| sensitive actions | `ApprovalRequired` / `Denied` |
| a decision engine | `Engine(config)` / `Guard(backend, token)` |

## ▶  Reproduce *your* symptom in 60 seconds

```
python -m pytest tests/test_symptoms.py -q
python tests/test_symptoms.py
```

## 🔬  Proof

```
 ✓ imports out of the box
 ✓ Cedar authorization denies by default, allows only on an explicit permit
 ✓ symptom tests pass — deny with no policy, allow with a permit
```

## 🧩 The rest of the stack — this is one control; the family is the moat

| the gap this package doesn't close alone | the sibling that does |
|---|---|
| who is asking (identity) | **sf-smarthardwareguard** |
| consent that stays in sync | **sf-consentsync** |
| the gate + human approval | **sf-smartgate** |

Closure is a property of the **stack** (24 installable packages + `iaiso-layer0-governor`, the out-of-process Layer-0 enforcer) plus the infra you run (egress proxy, the hypervisor/KVM host) — not of any single package.

Part of the IAIso / Smart family. Apache-2.0.

<!-- smarttasks-funding -->
## Supporting this work

Open-source work from **[SmartTasks.Cloud](https://smarttasks.cloud)**. We give back about 80% of
what we learn building SmartTasks - the vetted registry, [IAIso](https://github.com/SmartTasksOrg/IAISO)
and SmartFabric - as free, open tools, and we're for keeping a **human in the loop (HITL)**. Two ways
to keep it going:

- **[Fund the work](https://smarttasks.cloud/open-source)** - one-time or monthly, any amount helps
  keep these tools free. Already a monthly supporter? [Manage it here](https://smarttasks.cloud/open-source/manage).
- **[Rep the crew that keeps a human in the loop](https://smarttasks.cloud/shop)** - HITL merch
  (print-on-demand, U.S. shipping). The badge; the mission is the point.

Prefer not to spend anything? Sign up for updates on the same page - and share the work.
