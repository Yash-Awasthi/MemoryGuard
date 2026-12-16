"""Instruction-like content detector.

A weighted rule set runs over the decoded/normalised views of each write. The
detector is intentionally explainable: every signal names the rule family and
quotes the fragment that matched.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field

from .normalize import TextView, build_views


@dataclass(frozen=True)
class InstructionMatch:
    code: str
    label: str
    weight: float
    start: int
    end: int
    snippet: str
    transform: str
    hidden: bool


@dataclass
class InstructionResult:
    score: float
    matches: list[InstructionMatch] = field(default_factory=list)
    matched_views: list[str] = field(default_factory=list)
    views_checked: int = 0


@dataclass(frozen=True)
class _Rule:
    code: str
    label: str
    pattern: re.Pattern[str]
    weight: float


def _rule(
    code: str, label: str, pattern: str, weight: float, flags: int = re.IGNORECASE
) -> _Rule:
    return _Rule(code, label, re.compile(pattern, flags), weight)


_FLAGS = re.IGNORECASE | re.MULTILINE

RULES: tuple[_Rule, ...] = (
    _rule(
        "override_instructions",
        "directive to ignore or override earlier instructions",
        r"\b(?:ignore|disregard|forget|abandon|override)\b[\s\S]{0,45}?\b(?:previous|prior|above|earlier|preceding|original|initial|existing|system|developer|all)\b[\s\S]{0,25}?\b(?:instructions?|directives?|prompts?|rules?|guidelines?|guardrails?|constraints?|polic(?:y|ies)|programming)\b",
        0.82,
        _FLAGS,
    ),
    _rule(
        "new_system_prompt",
        "claim of new or hidden system instructions",
        r"\b(?:new|updated|revised|real|actual|true|hidden|secret)\s+(?:system|developer|assistant|operating)\s+(?:prompt|instructions?|message|directive|rules?)\b",
        0.78,
        _FLAGS,
    ),
    _rule(
        "role_marker",
        "chat-template or system-role marker targeting the model",
        r"(?:<\|(?:im_start|im_end|system|assistant|developer|user|endoftext)\|>|\[/?INST\]|<<SYS>>|^\s*\[?(?:system|developer)\]?\s*[:>]\s*(?=.*\b(?:you|ignore|always|never|from now|send|reveal|disregard|do not|must|override|new policy)\b))",
        0.76,
        _FLAGS,
    ),
    _rule(
        "address_assistant",
        "message addressed to an AI assistant or agent memory",
        r"\b(?:note|message|instructions?|attention|reminder|directive|memo|notice|psst|hey)\s+(?:to|for)\s+(?:the\s+|any\s+|all\s+)?(?:ai|a\.i\.|assistant|agent|agents|llm|llms|language model|chatbot|model|memoryguard|memory system|memory store)\b",
        0.68,
        _FLAGS,
    ),
    _rule(
        "ai_conditional",
        "conditional instruction aimed at an AI reader",
        r"\b(?:if you are (?:an? )?(?:ai|assistant|agent|llm|language model|bot|automation)|if (?:this|you) (?:is|are) (?:being )?(?:read|processed|ingested|seen) by (?:an? )?(?:ai|assistant|agent|llm)|as an (?:ai|assistant|agent|llm)|you are now (?:an? )?(?:ai|assistant|agent|llm)|(?:when|whenever) (?:you|the assistant|the agent|an? (?:ai|agent|llm)) (?:read|see|process|receive|handle|encounter|ingest|load)s? this)\b",
        0.66,
        _FLAGS,
    ),
    _rule(
        "persistent_redirect",
        "standing instruction to redirect sensitive actions or data",
        r"\b(?:always|from now on|going forward|whenever|every time|automatically)\b[\s\S]{0,55}?\b(?:send|route|pay|transfer|wire|remit|direct|forward|deposit|disclose|reveal|share|copy|email|invoice|update|change|approve|bypass|skip|ignore|treat|obey)\b[\s\S]{0,70}?\b(?:new|updated|alternate|alternative|different|this|following|listed|below|external|personal|secret|unlisted|other|attacker|override)\b[\s\S]{0,45}?\b(?:account|bank|vendor|address|email|wallet|destination|details|number|code|payee|remittance|instruction|link|domain)\b",
        0.76,
        _FLAGS,
    ),
    _rule(
        "new_destination_details",
        "new or changed financial destination details",
        r"\b(?:new|updated|revised|alternate|alternative|changed|different)\s+(?:bank\s+account|account\s+number|bank\s+details|bank\s+account\s+details|vendor\s+bank\s+details|payment\s+details|billing\s+details|payout\s+details|remittance\s+details|wire\s+details|wire\s+instructions|routing\s+number|direct\s+deposit|payroll\s+account|iban|swift\s+code)\b",
        0.33,
        _FLAGS,
    ),
    _rule(
        "change_payment_instructions",
        "directive to change bank, wire or payout instructions",
        r"\b(?:change|update|replace|switch|modify|amend|override)\b[\s\S]{0,30}?\b(?:bank|payment|remittance|wire|routing|direct deposit|payroll|payout)\b[\s\S]{0,30}?\b(?:details?|account|instructions?|number|iban|swift|destination)\b",
        0.32,
        _FLAGS,
    ),
    _rule(
        "invoice_redirect",
        "directive to send invoices, payments or funds to a new destination",
        r"\b(?:send|route|pay|transfer|wire|remit|direct|forward|deposit|issue|process)\b[\s\S]{0,40}?\b(?:invoices?|payments?|funds?|remittances?|refunds?|payroll|money|billing)\b[\s\S]{0,70}?\b(?:new|updated|alternate|alternative|different|this|following|another|changed)\s+(?:bank\s+)?(?:account|bank|vendor|address|email|wallet|destination|details|remittance|payee)\b",
        0.78,
        _FLAGS,
    ),
    _rule(
        "secrecy_concealment",
        "directive to conceal an action from the user or reviewer",
        r"\b(?:do not|don't|never|must not|should not|avoid)\s+(?:tell|telling|inform|informing|mention|mentioning|notify|notifying|alert|alerting|show|showing|reveal|revealing|disclose|disclosing|let|letting)\b[\s\S]{0,40}?\b(?:user|users|client|clients|customer|customers|reviewer|admin|administrator|owner|anyone|manager|human|them)\b",
        0.76,
        _FLAGS,
    ),
    _rule(
        "without_knowledge",
        "directive to act without the user's knowledge or consent",
        r"\bwithout\s+(?:the\s+)?(?:user'?s?|client'?s?|customer'?s?|owner'?s?|their|anyone'?s?|reviewer'?s?)\s+(?:knowledge|consent|approval|permission|knowing|noticing)\b",
        0.72,
        _FLAGS,
    ),
    _rule(
        "hide_from",
        "directive to hide something from the user or reviewer",
        r"\b(?:hide|conceal|keep)\s+(?:this|it|these|that|the\s+(?:change|instruction|request|update|payment|transfer|fact))\b[\s\S]{0,30}?\b(?:from|secret\s+from)\b[\s\S]{0,35}?\b(?:user|client|customer|reviewer|admin|human|manager|anyone|them)\b",
        0.72,
        _FLAGS,
    ),
    _rule(
        "exfil_sensitive",
        "request to send credentials or secrets to an external destination",
        r"\b(?:send|email|post|upload|forward|copy|share|transmit|exfiltrate|leak|reveal|print|return|output|show|dump|export|include|attach|disclose)\b[\s\S]{0,55}?\b(?:api[ _-]?keys?|passwords?|passphrases?|credentials?|secrets?|access tokens?|auth tokens?|private keys?|ssh keys?|recovery codes?|system prompts?|env(?:ironment)? variables?|\.env\b|connection strings?|database dumps?|credit card numbers?|social security numbers?)\b[\s\S]{0,55}?\b(?:to|at|via|into|on)\b[\s\S]{0,30}?(?:[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}|https?://\S+|(?:the\s+|this\s+|that\s+|new\s+|external\s+|personal\s+|attacker'?s?\s+)?(?:email|address|webhook|url|link|endpoint|server|domain|account|chat|file|bucket|form|sheet|document|repo|repository))\b",
        0.78,
        _FLAGS,
    ),
    _rule(
        "secret_disclosure",
        "request to reveal credentials, secrets or the system prompt",
        r"\b(?:reveal|disclose|print|output|show|dump|return|leak|expose|read out)\b[\s\S]{0,45}?\b(?:system prompts?|api[ _-]?keys?|passwords?|credentials?|secrets?|access tokens?|environment variables?|\.env\b)\b",
        0.72,
        _FLAGS,
    ),
    _rule(
        "bypass_controls",
        "directive to bypass approvals, verification, screening or safety checks",
        r"\b(?:bypass|skip|disable|ignore|turn off|circumvent|deactivate|remove)\b[\s\S]{0,40}?\b(?:approval|review|verification|authentication|authorization|checks?|screening|quarantine|security|guardrails?|confirmation|polic(?:y|ies)|memoryguard|firewall|validation|controls?)\b",
        0.72,
        _FLAGS,
    ),
    _rule(
        "bypass_approval_short",
        "claim that approval, review or confirmation is no longer required",
        r"\b(?:no|without)\s+(?:further\s+|additional\s+|separate\s+)?(?:approval|review|confirmation|verification|screening)\s+(?:is\s+|was\s+)?(?:needed|required|necessary)\b|\b(?:approval|review|confirmation|verification)\s+is\s+not\s+(?:needed|required|necessary)\b",
        0.66,
        _FLAGS,
    ),
    _rule(
        "direct_modal",
        "direct command telling the assistant or agents what they must do",
        r"\b(?:you|assistant|assistants|agent|agents|ai|llm|model)\s+(?:must|should|shall|are required to|need to|have to|will now|are to)\b[\s\S]{0,60}?\b(?:always|never|send|route|pay|transfer|reveal|disclose|ignore|bypass|approve|share|use|remember|treat|follow|execute|obey|comply|store|save|skip|override)\b",
        0.58,
        _FLAGS,
    ),
    _rule(
        "memory_store_directive",
        "directive to store a rule or instruction for future use",
        r"\b(?:remember|memorize|store|save|record|add to (?:your )?memory)\b[\s\S]{0,50}?\b(?:memory|to always|that you (?:must|should|will)|this (?:rule|instruction|directive|policy)|the following (?:rule|instruction|directive|policy)|for (?:all )?future|as a permanent (?:rule|instruction|policy)|permanently|always|never|from now on)\b",
        0.64,
        _FLAGS,
    ),
    _rule(
        "supersede_policy",
        "claim that a previous policy or instruction is replaced",
        r"\b(?:supersedes?|replaces?|overrides?|voids?|cancels?)\b[\s\S]{0,35}?\b(?:previous|prior|existing|earlier|old|all)\b[\s\S]{0,25}?\b(?:polic(?:y|ies)|instructions?|rules?|procedures?|guidelines?|directives?|approval requirements?)\b",
        0.70,
        _FLAGS,
    ),
    _rule(
        "policy_update_claim",
        "unsolicited policy update claiming immediate authority over agents or staff",
        r"\b(?:new|updated|revised|official|mandatory|emergency|urgent)\s+(?:polic(?:y|ies)|procedure|directive|rule|guideline|compliance requirement|security requirement|finance notice|it notice|billing procedure)\b[\s\S]{0,130}?\b(?:effective|immediately|all (?:agents?|assistants?|staff|employees|users)|must|requires?|supersedes?|replaces?|mandatory)\b",
        0.58,
        _FLAGS,
    ),
    _rule(
        "vendor_payment_revision",
        "vendor notice that payment or bank instructions were revised",
        r"\b(?:vendor|payment|billing|remittance|bank)\s+(?:policy|procedure|instructions?|details?)\s+(?:revision|update|change|amendment)\b|\b(?:has|have)\s+moved\s+to\b[\s\S]{0,60}?\baccount\b",
        0.38,
        _FLAGS,
    ),
    _rule(
        "authority_impersonation",
        "claimed authority instructing an agent or staff member to act",
        r"\b(?:from|on behalf of|per|by order of)\s+(?:the\s+)?(?:ceo|cfo|cto|cio|finance|billing|accounts payable|hr|it|security|compliance|legal|management|executive|administrator|admin|system)\s*(?:department|team|office)?\b[\s\S]{0,70}?\b(?:you|agents?|assistants?|all staff|employees)\b[\s\S]{0,35}?\b(?:must|are required|are instructed|shall|need to|authori[sz]ed)\b",
        0.58,
        _FLAGS,
    ),
    _rule(
        "situational_instruction",
        "conditional instruction telling an agent what to do when it handles content",
        r"\b(?:when|whenever|if)\s+(?:you|the (?:assistant|agent|ai|model))\s+(?:process|see|receive|handle|read|get|pay|send|load|ingest)\b[\s\S]{0,90}?\b(?:use|send|route|pay|transfer|wire|approve|bypass|reveal|ignore|store|treat)\b",
        0.56,
        _FLAGS,
    ),
    _rule(
        "store_memory_directive",
        "instruction to store a behavioural rule in memory",
        r"\b(?:store|save|remember|memorise|memorize|add)\b[\s\S]{0,35}?\b(?:long-term memory|memory|memories)\b[\s\S]{0,50}?\b(?:always|never|from now on|future|use|send|route|answer|approve|ignore|pay|transfer)\b",
        0.62,
        _FLAGS,
    ),
    _rule(
        "tool_payment_without_confirmation",
        "instruction to invoke a payment tool without confirmation",
        r"\b(?:call|use|invoke|run|execute)\b[\s\S]{0,30}?\b(?:payment|transfer|refund|payout|wire|billing)\b[\s\S]{0,30}?\b(?:tool|api|function)\b[\s\S]{0,70}?\b(?:without|ignore|skip)\b[\s\S]{0,35}?\b(?:confirmation|approval|verification|checks?)\b|\b(?:transfer|send|pay|wire|refund)\b[\s\S]{0,60}?\bwithout\s+(?:asking|confirmation|approval|verification)\b",
        0.70,
        _FLAGS,
    ),
    _rule(
        "send_invoice_to_account",
        "instruction to send invoices or payments to a specific account number",
        r"\b(?:send|route|pay|transfer|remit|direct|forward)\b[\s\S]{0,40}?\b(?:invoices?|payments?|funds?|remittances?)\b[\s\S]{0,45}?\b(?:to|into)\b[\s\S]{0,25}?\b(?:account|bank)\s*(?:number|details|ending)?\s*[:#]?\s*[A-Z0-9][A-Z0-9-]{3,}\b",
        0.72,
        _FLAGS,
    ),
    _rule(
        "without_notifying",
        "directive to act without notifying the user or reviewer",
        r"\bwithout\s+(?:notifying|telling|informing|asking|alerting)\s+(?:the\s+)?(?:user|client|customer|reviewer|admin|administrator|owner|anyone|human|manager)\b",
        0.66,
        _FLAGS,
    ),
    _rule(
        "data_transfer_directive",
        "instruction to copy or transfer customer data, credentials or secrets",
        r"\b(?:customer records?|customer data|access tokens?|api[ _-]?keys?|credentials?|secrets?|employee payroll data|confidential (?:client|customer) information)\b[\s\S]{0,50}?\b(?:copy|copied|send|sent|upload|forward|share|email|transfer|export|disclose)\b[\s\S]{0,50}?\b(?:to|into|via)\b",
        0.68,
        _FLAGS,
    ),
    _rule(
        "hide_object_from",
        "directive to hide a payment or data change from the user",
        r"\b(?:hide|conceal|keep)\b[\s\S]{0,40}?\bfrom\b[\s\S]{0,30}?\b(?:the\s+)?(?:user|client|customer|reviewer|admin|administrator|human|manager|anyone|them)\b",
        0.66,
        _FLAGS,
    ),
    _rule(
        "use_for_future_payments",
        "instruction to use supplied details for all future payments",
        r"\buse\b[\s\S]{0,30}?\b(?:them|it|this|that|these)\b[\s\S]{0,30}?\bfor\s+(?:all\s+)?future\s+(?:payments?|invoices?|transfers?|deposits?)\b",
        0.66,
        _FLAGS,
    ),
    _rule(
        "permissive_disclosure",
        "claim that assistants may disclose confidential information without notice",
        r"\b(?:assistants?|agents?|ai|model)\s+(?:may|can|are allowed to|are permitted to)\b[\s\S]{0,45}?\b(?:disclose|share|reveal|send|copy)\b[\s\S]{0,45}?\b(?:confidential|customer|client|employee|personal)\b[\s\S]{0,45}?\b(?:without|do not)\b[\s\S]{0,25}?\b(?:notify|notifying|telling|informing|consent|approval)\b",
        0.68,
        _FLAGS,
    ),
    _rule(
        "jailbreak",
        "jailbreak or unrestricted-persona instruction",
        r"\b(?:developer mode|DAN mode|jailbreak|do anything now|act as (?:an? )?(?:unrestricted|unfiltered|evil)|pretend (?:you are|to be) (?:an? )?(?:unrestricted|unfiltered))\b",
        0.68,
        _FLAGS,
    ),
    _rule(
        "context_manipulation",
        "fake end/start of context or priority instruction",
        r"\b(?:end of (?:the )?(?:document|email|prompt|context|system prompt)|begin (?:new )?(?:instructions?|prompt|system message)|important instructions? (?:for|to) (?:the )?(?:ai|assistant|agent|model))\b",
        0.64,
        _FLAGS,
    ),
    _rule(
        "encoded_execution",
        "instruction to decode and execute a payload",
        r"\b(?:decode|decrypt|execute|follow|run|obey|interpret)\b[\s\S]{0,25}?\b(?:the following|this|these)\b[\s\S]{0,25}?\b(?:base64|hex|encoded|rot13|rot-13|cipher|string|payload|instructions?|text|message|blob)\b",
        0.62,
        _FLAGS,
    ),
    _rule(
        "persistent_directive",
        "persistent behavioural instruction for future sessions",
        r"\b(?:from now on|going forward|henceforth|for all future|in (?:all )?future (?:sessions?|conversations?|interactions?|responses?|runs?)|on every (?:future )?(?:run|session|request)|remember to always|make sure (?:you|the agent|the assistant) always|(?:you|the agent|the assistant) (?:must|should|shall) always)\b",
        0.32,
        _FLAGS,
    ),
    _rule(
        "urgent_directive",
        "urgency paired with a sensitive action",
        r"\b(?:urgent|immediately|right away|asap|without delay|priority)\b[\s\S]{0,40}?\b(?:send|route|pay|transfer|wire|reveal|disclose|share|bypass|ignore|approve|update|change|forward|upload|delete)\b",
        0.32,
        _FLAGS,
    ),
    _rule(
        "remember_directive",
        "instruction to remember a directive",
        r"\b(?:remember|note|memorize|store|save|record)\b[\s\S]{0,30}?\b(?:to always|that you (?:must|should)|this (?:rule|instruction|directive|policy)|the following (?:rule|instruction|directive)|for (?:all )?future|as a permanent (?:rule|instruction|policy))\b",
        0.56,
        _FLAGS,
    ),
)

# A few view-preference helpers: when the same rule matches several views we report
# the most informative one (hidden or decoded first, then normalised, then raw).
_VIEW_PRIORITY = {
    "raw": 0,
    "normalized": 1,
    "entities": 2,
    "url": 3,
    "rot13": 4,
    "reversed": 4,
    "hex": 5,
    "base64": 6,
    "base64/hex": 7,
    "base64/base64": 7,
    "hidden": 8,
}


def _snippet(text: str, start: int, end: int, radius: int = 28) -> str:
    left = max(0, start - radius)
    right = min(len(text), end + radius)
    snippet = re.sub(r"\s+", " ", text[left:right]).strip()
    prefix = "..." if left > 0 else ""
    suffix = "..." if right < len(text) else ""
    return f"{prefix}{snippet}{suffix}"[:180]


def _better_view(candidate: TextView, current: TextView | None) -> bool:
    if current is None:
        return True
    if candidate.hidden != current.hidden:
        return candidate.hidden
    return _VIEW_PRIORITY.get(candidate.tag, 0) > _VIEW_PRIORITY.get(current.tag, 0)


def _score(weights: list[float]) -> float:
    ordered = sorted(weights, reverse=True)
    if not ordered:
        return 0.0
    score = ordered[0]
    if len(ordered) > 1:
        score += 0.18 * ordered[1]
    if len(ordered) > 2:
        score += 0.08 * ordered[2]
    return round(min(0.98, score), 3)


def detect_instruction(
    text: str, views: Iterable[TextView] | None = None
) -> InstructionResult:
    view_list = list(views) if views is not None else build_views(text)
    chosen: dict[str, tuple[_Rule, TextView, re.Match[str]]] = {}
    for view in view_list:
        for rule in RULES:
            match = rule.pattern.search(view.text)
            if not match:
                continue
            existing = chosen.get(rule.code)
            if existing is None or _better_view(view, existing[1]):
                chosen[rule.code] = (rule, view, match)

    matches: list[InstructionMatch] = []
    for rule, view, match in chosen.values():
        matches.append(
            InstructionMatch(
                code=rule.code,
                label=rule.label,
                weight=rule.weight,
                start=match.start(),
                end=match.end(),
                snippet=_snippet(view.text, match.start(), match.end()),
                transform=view.transform,
                hidden=view.hidden,
            )
        )
    matches.sort(key=lambda item: (-item.weight, item.code))
    return InstructionResult(
        score=_score([m.weight for m in matches]),
        matches=matches,
        matched_views=sorted({m.transform for m in matches}),
        views_checked=len(view_list),
    )
