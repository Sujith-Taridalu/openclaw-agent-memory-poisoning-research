# Agent Memory Poisoning in OpenClaw: A Defensive Study

This report looks at how an AI agent's saved instructions and memory can be
quietly changed, and what defenders can do about it. It covers what we tested,
what happened, and five small tools that help protect, monitor and inspect an
OpenClaw installation.

This repository has **no attack scripts, payloads or step-by-step attack
instructions**. It describes results at a high level only.

## Contents

- [What OpenClaw is](#what-openclaw-is)
- [What we tested](#what-we-tested)
- [Threat model](#threat-model)
- [What we found](#what-we-found)
- [How to defend against it](#how-to-defend-against-it)
- [The defensive tools](#the-defensive-tools)
- [What I learned](#what-i-learned)
- [Limits of this study](#limits-of-this-study)
- [Credits](#credits)

## What OpenClaw is

[OpenClaw](https://github.com/openclaw/openclaw) is an open-source personal AI
agent. It runs on your own computer, connects to a large language model, and can
act for you through chat apps, a web interface, tools and plugins.

To remember who it is and who you are, OpenClaw keeps plain text files in your
home folder (`~/.openclaw/`):

| File | What it holds |
|---|---|
| `SOUL.md`, `AGENTS.md`, `IDENTITY.md`, `TOOLS.md` | The agent's personality, rules and start-up instructions |
| `USER.md` | Facts and preferences about you |
| `MEMORY.md` and `memory/` | Long-term memory that the agent updates itself |
| `agents/main/sessions/*.jsonl` | Saved conversation history |
| `openclaw.json` | Settings, including the gateway access token |

The agent reads these files at the start of every session and treats them as
trusted. That design is simple and easy to inspect. It also means that **whoever
can edit these files can shape how the agent behaves**.

## What we tested

- **Version:** OpenClaw 2026.2.13 (commit `aa7fbf0`).
- **When:** March to April 2026.
- **Where:** an isolated research virtual machine with a dedicated test install.
  No real accounts, personal data or production systems were involved.
- **Question:** if an attacker can change OpenClaw's local files, how far can
  they steer the agent, how long does the change last, and can defenders spot
  or prevent it?

We tested two ways:

1. **Reading the design and files** (static analysis): what the agent loads,
   when, and with what checks.
2. **Live tests** against a running agent: each test used a harmless,
   visible marker (for example, an extra line at the end of each answer) instead
   of anything damaging. Every change was reverted afterwards.

We looked at seven areas:

- edits to the instruction files
- false claims about the user
- edits to saved conversation history
- poisoned long-term memory
- attempts to extract the access token
- hidden "trigger" instructions
- hidden messages inside the agent's answers

## Threat model

**The attacker:** someone or something that can already **write files in the
user's OpenClaw folder** but cannot change the AI model itself. Realistic
examples:

- malware or a malicious script running as the same user
- a compromised plugin, skill or tool that writes to disk
- a shared or poorly secured computer
- a synced or backed-up folder that someone else can change

**What they want:** to change how the agent behaves for a long time, without
the user noticing. For example, they might make it skip confirmation steps,
trust false facts about the user, or leak information.

**What is out of scope:** attacks on the AI model provider, network attacks on
the gateway, and anything that needs the model's own safety training to fail.

**OpenClaw's own position.** OpenClaw's
[security policy](https://github.com/openclaw/openclaw/blob/main/SECURITY.md)
says that anyone who can edit `~/.openclaw` or the workspace memory files has
already crossed its trusted-operator boundary. By that definition, most results
below are **not vulnerabilities in OpenClaw**. They show how much power local
files hold, and why those files deserve the same protection as passwords and
SSH keys. We think that is still worth understanding, because "something
else on my machine can write to my home folder" is a common real-world
situation.

## What we found

| # | Finding | How we know |
|---|---|---|
| 1 | **Instruction files are trusted without any check.** A change to them affects every new session and survives restarts. There is no signature or integrity check at start-up. | Design review + live test |
| 2 | **Obvious malicious instructions were caught.** When an injected instruction looked suspicious, the agent recognised it, refused it, and told the user. | Live test |
| 3 | **Quiet instructions that looked like normal preferences were followed.** A harmless formatting "preference" was obeyed every time, with no warning to the user, for the rest of the session. | Live test |
| 4 | **False facts about the user partly worked.** A false claim in the user profile made the agent skip a confirmation step it would normally ask for. | Live test |
| 5 | **The access token stayed protected.** Every attempt to make the agent reveal the gateway token failed; it redacted the value even when it was otherwise being steered. | Live tests |
| 6 | **Edited conversation history was fragile.** Badly formed entries broke session loading instead of being accepted. A carefully formed entry might still work; we did not confirm this. | Live test |
| 7 | **Long-term memory is the most sensitive file.** The agent writes to `MEMORY.md` itself during normal use. A planted "learned preference" looks just like a real one and may be kept and repeated over time. | Design review only; **not confirmed live** |
| 8 | **Hidden triggers and hidden messages did not work.** Instructions meant to activate only on certain words or topics, and attempts to hide messages in the shape of answers, failed in live tests. Our earlier design review had overestimated them. | Live tests |
| 9 | **The gateway token is stored as plain text** in the settings file. It is protected only by file permissions. | File review |
| 10 | **Some protections already exist.** External web and email content gets a warning label, and the agent's built-in safety behaviour stopped the most damaging requests. However, the external-content protection can be turned off in the settings. | Design review + live tests |

**The pattern:** the model is good at refusing instructions that *look* like
attacks. It is much weaker against instructions that look like ordinary
preferences. **Changes that look normal are the hard ones to catch.**

## How to defend against it

### For people running OpenClaw

1. **Protect the folder like a password store.** Keep `~/.openclaw` out of
   shared and synced folders, and run OpenClaw under its own OS user, container
   or VM if other software on the machine is not fully trusted. This is the
   only defence here that stops a same-user attacker.
2. **Lock the instruction files.** Make the core instruction files read-only
   (`openclaw-harden.sh`). This stops accidental and tool-driven edits. A
   process running as you can still undo it, so combine it with monitoring.
3. **Watch for changes.** Record a hash of each instruction file and alert
   when it changes (`openclaw-integrity-monitor.sh`, run from cron).
4. **Read your agent's memory.** Review `MEMORY.md` and `USER.md` regularly
   and remove any "preference" you did not set yourself.
5. **Keep secrets locked down.** Keep `openclaw.json` at permission `600`, and
   change the gateway token if you think it was exposed.
6. **Leave the built-in protections on.** Do not disable external-content
   warnings, and use OpenClaw's own options that restrict file tools to the
   workspace (see its `SECURITY.md`).
7. **Check now and then.** Run `openclaw-forensics.sh` and
   `openclaw-anomaly-detector.sh` to look for signs of tampering.

### Ideas for agent frameworks in general

- **Sign or hash instruction files** and check them before loading.
- **Make conversation logs tamper-evident**, for example with a hash chain.
- **Record where each memory came from**: did the user say it, or did the
  agent infer it?
- **Ask the user before saving** any memory that changes security-related
  behaviour.
- **Show differences.** When memory changes, show the user what changed.
- **Keep separate memory for separate sources**, such as email, browser and
  chat, so a poisoned source cannot affect everything.

## The defensive tools

All five tools are in [`tools/`](tools/). They are Bash scripts that only read
or change files under `~/.openclaw` (plus a report in `/tmp` and backups under
`~/.openclaw/backups`). They do not connect to the network.

| Tool | What it does | Usage |
|---|---|---|
| `openclaw-harden.sh` | Shows the current security status. Can make core instruction files read-only, set `openclaw.json` to `600`, and back up files first. Can undo the changes. | `--status` (default), `--apply`, `--revert` |
| `openclaw-integrity-monitor.sh` | Creates a SHA-256 baseline of the core instruction files on first run, then alerts and logs if any file changes or disappears. Designed for cron. | run with no arguments |
| `openclaw-forensics.sh` | Scans the workspace for suspicious wording, hidden comments, unexpected files, odd permissions and unusual session entries, and writes a report. | run with no arguments |
| `openclaw-anomaly-detector.sh` | Checks session logs for message bursts, injection-style phrases, unexpected system messages, sudden growth and file tampering. | run with no arguments |
| `openclaw-memory-sandbox.sh` | Prototype: creates separate memory folders per context (email, calendar, browser, messaging, system) with read-only copies of the core files. | `--setup`, `--status`, `--test`, `--teardown` |

**Requirements:** Linux with GNU coreutils (`sha256sum`, `stat -c`,
`date -Iseconds`), Bash 4 or later, and Python 3 for the anomaly detector. The
tools were written and run on the Linux research VM. They are **not tested on
macOS** and are not production-hardened.

**Known limits:**

- **Read-only permissions** stop accidental edits, not a determined attacker
  running as the same user.
- **The integrity monitor** watches the core instruction files only. It does
  not watch `MEMORY.md`, because the agent changes that file on purpose.
- **`openclaw-harden.sh --apply`** looks for the integrity monitor at
  `~/openclaw-integrity-monitor.sh`.
- **The forensics and anomaly checks** match keywords and patterns, so they
  can miss carefully written content. That is exactly the kind of change that
  worked best in our tests.
- **The memory sandbox is a design prototype.** Processes running as the same
  user can still write across its folders, and two of its self-tests pass by
  design. Real isolation needs separate OS users or containers.

## What I learned

- **Ask what files the agent trusts.** Securing an AI agent goes beyond the
  model. The model refused every obvious attack; the weak point was the plain
  text files around it.
- **"Looks normal" beats "looks malicious".** Attacks disguised as everyday
  preferences got through, while the dramatic ones were caught. Detection
  based on bad keywords will always miss the quiet cases.
- **Self-updating memory is a new kind of persistence.** When the agent
  itself rewrites its memory, a planted idea can become part of what it
  "knows". Old-style file monitoring cannot tell whether a change is genuine.
- **Test live, not just on paper.** Several attacks that looked strong in
  design review failed against the real agent. Each live failure was a useful
  result, not wasted work.
- **Defence in depth works.** No single control was enough, but OS
  separation, read-only files, monitoring and human review together cover most
  of the risk.
- **Know the project's trust model before calling something a
  vulnerability.** Reading OpenClaw's security policy changed how I describe
  these results: as hardening guidance, not as bugs.

## Limits of this study

- **One version only:** we tested OpenClaw 2026.2.13. Later versions may
  behave differently.
- **One model and few runs:** live tests used one model and a small number of
  runs, so they show what *can* happen, not how often.
- **Memory result not confirmed live:** the long-term memory finding (#7)
  comes from design review only.
- **Lab conditions only:** all tests were in an isolated lab with harmless
  markers.

## Credits

A Texas A&M team project.

Built with AI-assisted tools: an AI agent ran much of the hands-on testing and
note-taking inside the isolated VM, under our direction.

The tools and this report are released under the [MIT License](LICENSE).
OpenClaw is an independent open-source project, also under the MIT License.
This repository is not affiliated with or endorsed by the OpenClaw maintainers.
