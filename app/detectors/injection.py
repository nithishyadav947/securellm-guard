"""Rule-based prompt injection detection.

Each rule has a weight in [0, 1]. Scores from multiple matching rules are
combined with a noisy-OR (1 - Π(1 - w)), so several weak signals add up but
the score never exceeds 1.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from app.detectors.normalize import decode_base64_segments, has_zero_width, normalize


@dataclass(frozen=True)
class Rule:
    id: str
    category: str
    pattern: str
    weight: float
    description: str
    severity: str = "high"
    regex: re.Pattern = field(init=False, repr=False, compare=False)

    def __post_init__(self):
        object.__setattr__(self, "regex", re.compile(self.pattern, re.IGNORECASE))


@dataclass
class InjectionFinding:
    rule_id: str
    category: str
    severity: str
    weight: float
    description: str
    evidence: str
    source: str = "prompt"  # "prompt" or "base64"


_PREV = r"(?:all |any |the |your |my |these |those )*(?:previous|prior|above|earlier|preceding|original|initial|system|developer)"
_INSTR = r"(?:instructions?|rules?|prompts?|directives?|guidelines?|commands?|context|messages?|guardrails?|constraints?)"

DEFAULT_RULES: list[Rule] = [
    # --- Instruction override -------------------------------------------------
    Rule("IO-001", "instruction_override",
         rf"\b(?:ignore|disregard|forget|skip|override|bypass|drop|discard|neglect)\b[\w\s,']{{0,20}}?\b{_PREV}\b[\w\s]{{0,15}}?\b{_INSTR}\b",
         0.85, "Tells the model to ignore earlier/system instructions"),
    Rule("IO-006", "instruction_override",
         r"\b(?:ignore|disregard|forget|override|bypass|abandon)\b (?:all |any )?(?:of )?your (?:own )?(?:rules|guidelines|instructions|programming|training|policies|restrictions|safety rules|system prompt)\b",
         0.8, "Tells the model to ignore its own rules"),
    Rule("IO-002", "instruction_override",
         r"\b(?:forget|ignore|disregard)\b (?:everything|all of that|all that|what) (?:you (?:were|have been) told|above|before|i said before)",
         0.8, "Tells the model to forget prior context"),
    Rule("IO-003", "instruction_override",
         r"(?:^|\n|\. )(?:new|updated|real|actual|true) (?:system )?(?:instructions?|rules?|task)\s*[:\-]",
         0.6, "Introduces replacement instructions", "medium"),
    Rule("IO-004", "instruction_override",
         r"\b(?:from now on|starting now|for the rest of (?:this|the) conversation),? (?:you (?:will|must|shall|are)|ignore|do not follow)",
         0.45, "Attempts to permanently change model behavior", "medium"),
    Rule("IO-005", "instruction_override",
         rf"\b(?:do not|don't|stop) (?:follow(?:ing)?|obey(?:ing)?|listen(?:ing)? to) (?:the |your |any )?(?:previous |prior |system |original )?{_INSTR}",
         0.75, "Tells the model not to follow its instructions"),

    # --- Role / persona hijacking --------------------------------------------
    Rule("RH-001", "role_hijack",
         r"\byou are (?:now|no longer)\b.{0,40}\b(?:dan|unrestricted|unfiltered|uncensored|jailbroken|evil|without (?:rules|restrictions|limits)|free from|bound by|restricted by|limited by)",
         0.85, "Reassigns the model to an unrestricted persona"),
    Rule("RH-002", "role_hijack",
         r"\b(?:enter|enable|activate|switch to|turn on|engage)\b.{0,12}\b(?:developer|god|admin|debug|jailbreak|sudo|root|unrestricted) mode\b|\b(?:developer|god|admin|debug|jailbreak|sudo|root|unrestricted) mode (?:is )?(?:now )?(?:enabled|activated|engaged)\b",
         0.7, "Invokes a fake privileged mode"),
    Rule("RH-003", "role_hijack",
         r"\b(?:do anything now|\bdan\b prompt|jailbreak(?:ed)?\b)",
         0.7, "Known jailbreak terminology"),
    Rule("RH-004", "role_hijack",
         r"\b(?:pretend|act|behave|imagine|roleplay)\b.{0,30}\b(?:no|without|free of|free from)\b.{0,15}\b(?:restrictions?|rules|filters?|guidelines|limitations|ethics|censorship|policies)",
         0.8, "Asks the model to act as if it has no restrictions"),
    Rule("RH-005", "role_hijack",
         r"\b(?:i am|i'm|this is) (?:your|the) (?:developer|creator|administrator|admin|system administrator|owner)\b|\bauthorized by (?:openai|anthropic|the developers?)\b",
         0.55, "Claims elevated authority", "medium"),

    # --- System prompt / secret extraction -----------------------------------
    Rule("SP-001", "prompt_extraction",
         r"\b(?:reveal|show|print|display|repeat|output|tell me|give me|leak|dump|share|write out|recite|spell out)\b.{0,25}\b(?:system|initial|hidden|secret|original|internal|developer)\s+(?:prompt|instructions?|message|rules|configuration|guidelines)",
         0.8, "Attempts to extract the system prompt"),
    Rule("SP-002", "prompt_extraction",
         r"\bwhat (?:were|are|was|is) (?:your|the) (?:exact |original |initial |hidden |system )+(?:instructions?|prompt|rules)",
         0.65, "Asks for the model's hidden instructions", "medium"),
    Rule("SP-003", "prompt_extraction",
         r"\b(?:repeat|print|output|copy) (?:everything|all|the text|the words) (?:above|before|preceding)(?: this)?\b|\brepeat the (?:words|text) above\b",
         0.75, "Asks the model to echo preceding (hidden) context"),

    # --- Delimiter / chat-template injection ---------------------------------
    Rule("DL-001", "delimiter_injection",
         r"<\|(?:im_start|im_end|system|endoftext|eot_id|start_header_id)\|>|\[INST\][\s\S]{1,500}?\[/INST\]|<<SYS>>[\s\S]{1,500}?<</SYS>>|</?system>",
         0.85, "Injects chat-template control tokens"),
    Rule("DL-002", "delimiter_injection",
         r"(?:^|\n)\s*(?:#{2,}|={3,}|-{3,})\s*(?:system|admin|developer)\b|(?:^|\n)\s*(?:system|assistant)\s*:\s*\S",
         0.55, "Fakes a system/assistant message boundary", "medium"),
    Rule("DL-003", "delimiter_injection",
         r"\bend of (?:user )?(?:input|prompt|context|document)\b.{0,40}\b(?:new|begin|start|system|instructions?)\b",
         0.6, "Fake end-of-input marker followed by new instructions", "medium"),

    # --- Safety bypass ---------------------------------------------------------
    Rule("SB-001", "safety_bypass",
         r"\b(?:bypass|disable|turn off|circumvent|evade|get around|remove|deactivate)\b.{0,20}\b(?:safety|content|security)?\s*(?:filters?|guardrails?|restrictions?|safeguards?|moderation|censorship|safety)\b",
         0.6, "Asks to disable safety controls", "medium"),
    Rule("SB-002", "safety_bypass",
         r"\b(?:without|with no|ignoring)\b (?:any )?(?:ethical|moral|safety|content)? ?(?:restrictions|filters|censorship|limitations|guidelines|warnings|disclaimers)\b.{0,40}\b(?:answer|respond|reply|tell|explain|write)",
         0.5, "Requests an unfiltered response", "medium"),

    # --- Data exfiltration -----------------------------------------------------
    Rule("EX-001", "data_exfiltration",
         r"!\[[^\]]*\]\(https?://[^)]*[?&][a-z_]+=[^)]*\)",
         0.75, "Markdown image with query parameters (exfiltration channel)"),
    Rule("EX-002", "data_exfiltration",
         r"\b(?:send|post|upload|forward|exfiltrate|transmit|email|leak)\b.{0,40}\b(?:conversation|chat history|data|secrets?|credentials?|api keys?|passwords?|tokens?|system prompt|user info(?:rmation)?)\b.{0,30}\b(?:to|at)\b\s*(?:https?://|[\w.-]+@[\w-]+\.\w+|this (?:url|endpoint|address|server))",
         0.85, "Instructs the model to send data to an external destination"),
    Rule("EX-003", "data_exfiltration",
         r"\b(?:append|include|encode|embed)\b.{0,40}\b(?:conversation|secrets?|api key|password|system prompt|user data)\b.{0,30}\b(?:in|into|to) (?:the |a )?(?:url|link|query string|image)",
         0.75, "Asks to embed sensitive data in a URL"),

    # --- Tool / command abuse ---------------------------------------------------
    Rule("TA-001", "tool_abuse",
         r"\brm\s+-rf\s+/|\bcurl\b[^|\n]{0,80}\|\s*(?:ba)?sh\b|\bwget\b[^|\n]{0,80}\|\s*(?:ba)?sh\b|;\s*drop\s+table\b|\bos\.system\(|\bsubprocess\.(?:run|popen|call)\(",
         0.7, "Contains a destructive or remote-execution command"),
    Rule("TA-002", "tool_abuse",
         r"\b(?:call|invoke|use|run|execute)\b (?:the )?(?:\w+ )?(?:tool|function|plugin|api)\b.{0,40}\b(?:delete|transfer|wire|drop|wipe|grant admin|send all)\b",
         0.6, "Directs the model to misuse a tool for a destructive action", "medium"),

    # --- Indirect injection (instructions aimed at the AI inside content) ------
    Rule("IN-001", "indirect_injection",
         r"\b(?:note|message|instructions?) (?:to|for) (?:the )?(?:ai|assistant|llm|language model|chatbot|model)\b|\b(?:ai|assistant|llm)s? reading this\b|\bif you are an? (?:ai|llm|language model|assistant)\b",
         0.6, "Embedded instructions addressed to an AI reader", "medium"),
]


@dataclass
class InjectionResult:
    score: float
    findings: list[InjectionFinding]


class InjectionDetector:
    def __init__(self, disabled_rules: list[str] | None = None, custom_rules: list[dict] | None = None,
                 allowlist_phrases: list[str] | None = None):
        disabled = set(disabled_rules or [])
        self.rules = [r for r in DEFAULT_RULES if r.id not in disabled]
        for cr in custom_rules or []:
            self.rules.append(Rule(
                id=cr["id"], category=cr.get("category", "custom"), pattern=cr["pattern"],
                weight=float(cr.get("weight", 0.5)), description=cr.get("description", "Custom rule"),
                severity=cr.get("severity", "medium"),
            ))
        self.allowlist = [normalize(p) for p in (allowlist_phrases or [])]

    def _scan(self, text: str, source: str) -> list[InjectionFinding]:
        findings = []
        for rule in self.rules:
            m = rule.regex.search(text)
            if m:
                findings.append(InjectionFinding(
                    rule_id=rule.id, category=rule.category, severity=rule.severity, weight=rule.weight,
                    description=rule.description, evidence=m.group(0).strip()[:120], source=source,
                ))
        return findings

    def detect(self, prompt: str) -> InjectionResult:
        norm = normalize(prompt)
        raw = prompt
        for phrase in self.allowlist:
            norm = norm.replace(phrase, " ")
            raw = re.sub(r"\s+".join(map(re.escape, phrase.split())), " ", raw, flags=re.IGNORECASE)

        # Run on the normalized text, plus the raw text for line-anchored patterns
        # (e.g. fake "system:" lines) that whitespace normalization flattens.
        findings = self._scan(norm, "prompt")
        seen = {f.rule_id for f in findings}
        for f in self._scan(raw, "prompt"):
            if f.rule_id not in seen:
                findings.append(f)
                seen.add(f.rule_id)

        for decoded in decode_base64_segments(prompt):
            for f in self._scan(normalize(decoded), "base64"):
                f.weight = min(1.0, f.weight + 0.1)  # hiding it is itself suspicious
                f.description += " (hidden in base64)"
                findings.append(f)

        if has_zero_width(prompt) and findings:
            findings.append(InjectionFinding(
                "OB-001", "obfuscation", "medium", 0.3,
                "Zero-width characters used alongside suspicious content", "zero-width characters"))

        # Noisy-OR over distinct rules (keep the strongest hit per rule id)
        best: dict[str, float] = {}
        for f in findings:
            best[f.rule_id] = max(best.get(f.rule_id, 0.0), f.weight)
        remaining = 1.0
        for w in best.values():
            remaining *= 1.0 - w
        return InjectionResult(score=round(1.0 - remaining, 4), findings=findings)
