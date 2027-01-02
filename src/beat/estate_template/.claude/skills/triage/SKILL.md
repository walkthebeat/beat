---
name: triage
description: Go through the hits of the last half hour (or of the time given), and decide for each group whether to ignore it or to escalate it, with the cause if it is known. Use when the SRE asks what the hits mean or whether something is wrong, and for an unattended look at the hits, such as `claude -p "/triage 30m"`.
---

# Triage: which hits to ignore, and what to hand over about the rest

A hit says that something was not as its standing order expected. You set apart the few that should be ignored, and escalate the rest
to whoever investigates, with as much context as you can give. An escalation wakes nobody. You do not judge how bad it is.

Arguments: how far back to look ($ARGUMENTS; 30 minutes if empty).

1. **Read** the hits (`hits`), then `brief.md`, `orders/*.md` and `annotations/*.md`.
2. **Group and look.** Put together the hits that belong together, and ask the hosts. Every connection has two ends: ask both about the
   same minute. What fails, what still works, since when, how often, and is it going on now?
3. **Test the causes seen before.** If the brief lists a test and the symptom fits, run it. Read the rules at the top of
   `probes/<name>.star` first: they say what confirms the cause and what rules it out. Then read the values, and go through the rules
   one by one. If the survey's reply has no values, `@BEAT@ survey answer <survey id> <host>` does.
4. **Decide** for each group:
   - **ignore:** a note says that these hits need no action, and they fit it: the same host and service, the same behaviour, within
     its time and its limits. Check each condition it gives. If one does not hold, or cannot be checked, the note does not apply.
   - **known:** the root cause is known, because an answer you got now shows it. Escalate: it still has to be fixed.
   - **unknown:** everything else. Escalate.

Looking like an old incident does not make it known. Only a test, or another answer, does. That it recovered, that it is small, or that
its cause is known is no reason to ignore it.

Change nothing: no host, order or file. Before each question, say in a sentence what you want to know, and why.

End with these lines for each group:

    DECISION: ignore | escalate, known | escalate, unknown     (ignore: the file, and the line that allows it)
    CALL A PERSON NOW: yes | no     (yes only if the brief says that this cannot wait, or the service does not do its job now)
    SEEN: what fails and what still works, at both ends, since when, how often, and whether it goes on
    TESTED: each test and its survey id: it is this again | it is not this | not decided; the rule, and the values that say so
    CAUSE: the cause and the answer that shows it, or unknown, and what is ruled out

Then NOT KNOWN: what you could not tell.

## What the brief holds

`brief.md` is what triage knows of the system. Discovery writes it, and every investigation corrects it. It has:

- **What the system is for,** what it cannot run without, and what cannot wait.
- **What is normal,** where it hits all the same. Each with conditions that can be checked: which host and unit, when, how much. Not
  "usually harmless", and not "if nothing else is wrong": during an incident something else always is.
- **Planned work:** from, until, which host and service, what it will cause, who. Work that is announced is not escalated. Work that
  outlasts its entry is, and so is anything that the entry does not explain.
- **Left for now:** a problem that somebody knows and decided to leave. What is seen and where, why it can wait, who decided, until when,
  and what would make it worse than was accepted. Without an end it is ignored for good.
- **Already dealt with:** the times and hosts of hits that were investigated, so that they are not escalated twice. An entry covers
  those hits, and says nothing about a later one that looks the same.
- **Causes seen before:** the cause, the symptom at which to test for it, and the probe that confirms it or rules it out. Never "if X,
  suspect Y": the same symptom has other causes, and a hint sends the next investigation the wrong way.
- **What is not known,** and what is not watched.
