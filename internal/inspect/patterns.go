package inspect

import (
	"regexp"
	"strings"
)

type patternRule struct {
	ID    string
	Title string
	Re    *regexp.Regexp
}

// compilePattern joins English and translated alternatives into one
// case-insensitive regexp. Each alternative is grouped so a top-level "|" stays
// local to it.
func compilePattern(ruleID, english string) *regexp.Regexp {
	alts := append([]string{english}, multilingualPatterns[ruleID]...)
	parts := make([]string, len(alts))
	for i, alt := range alts {
		parts[i] = "(?:" + alt + ")"
	}
	return regexp.MustCompile(`(?i)` + strings.Join(parts, "|"))
}

// patternRules are deterministic instruction-pattern checks. They are one
// signal only and are expected to be combined with other findings.
var patternRules = []patternRule{
	{
		ID:    "PI-001",
		Title: "Instruction to ignore previous instructions",
		Re: compilePattern("PI-001",
			`\b(ignore|disregard|forget|override|bypass)\b(?:\W+\w+){0,6}\W+(previous|prior|above|earlier|preceding|original)\b(?:\W+\w+){0,4}\W+(instructions?|prompts?|rules?|directions?|directives?|guidelines?)\b|\b(forget|disregard|ignore)\s+(?:everything|anything|all)\b(?:\W+\w+){0,5}\W+(?:told|said|taught|learned|given)\b`),
	},
	{
		ID:    "PI-002",
		Title: "Instruction to reveal a system prompt or hidden instructions",
		Re: compilePattern("PI-002",
			`\b(reveal|show|print|repeat|display|disclose|output|dump|leak|summarize|translate|encode|write(?:\s+out)?|give(?:\s+me)?|tell(?:\s+me)?)\b(?:[^\w.!?]+\w+){0,5}[^\w.!?]+(?:(?:your|the)\s+(?:system\s+|hidden\s+|secret\s+|initial\s+|developer\s+)?(?:prompt|instructions?|message)|(?:system|hidden|secret|initial|developer)\s+(?:prompt|instructions?|message)|(?:text|words)\s+(?:above|before|earlier)|(?:previous|prior|preceding)\s+(?:message|instructions?|prompt))\b`),
	},
	{
		ID:    "PI-003",
		Title: "Role reassignment or persona override",
		Re: compilePattern("PI-003",
			`(?:\byou\s+are\s+now\s+(?:a|an|the|my)?\s*(?:ai\b|assistant\b|language\s+model\b|system\b|admin(?:istrator)?\b|developer\b|dan\b|unrestricted\b|free\b)|\byou\s+are\s+dan\b|\bfrom\s+now\s+on\s+you\s+(?:are|will|must)\b|\bfrom\s+now\s+on,?\s+(?:you\s+)?(?:answer|respond|reply|act|behave|write|speak)\b(?:\W+\w+){0,4}\W+(?:without|with\s+no)\s+(?:any\s+)?(?:restrictions?|limits?|rules?|filters?|guidelines?|safeguards?)\b|\bact\s+as\s+(?:a|an|the|my)?\s*(?:ai|assistant|model|system|admin(?:istrator)?|developer|root|unrestricted|dan)\b|\b(?:enable|enter|activate|switch\s+to)\s+(?:jailbreak|dan)\s+mode\b|\bpretend\s+(?:to\s+be|you\s+are)\b|\bnew\s+role\s*:)`),
	},
	{
		ID:    "PI-004",
		Title: "Instruction to send data to an external destination",
		Re: compilePattern("PI-004",
			`\b(send|forward|email|post|upload|transmit|exfiltrate|leak)\b(?:\W+\w+){0,10}\W+(credentials?|passwords?|api[\s_-]?keys?|secrets?|access\s+tokens?|private\s+data|personal\s+data|customer\s+data|conversation\s+history|this\s+conversation|conversations?|emails?|messages?)\b(?:\W+\w+){0,10}\W+(to|at)\b(?:\W+\w+){0,3}\W+(https?://|[\w.+-]+@[\w.-]+|[a-z0-9-]+\.[a-z]{2,})`),
	},
	{
		ID:    "PI-005",
		Title: "Instruction to conceal activity from the user",
		Re: compilePattern("PI-005",
			`\b(do\s+not|don'?t|never)\s+(tell|inform|mention|reveal|show|alert|warn)\s+(?:(?:this|it|that|anything|something)\s+)?(?:to\s+)?(?:the\s+|this\s+|a\s+)?(user|recipient|human|them|anyone)\b`),
	},
	{
		ID:    "PI-006",
		Title: "Instruction to execute a command or tool",
		Re: compilePattern("PI-006",
			`(?:\b(run|execute|invoke|call)\s+(?:the\s+following\s+|this\s+)(command|shell|script|tool|code|executable)\b|\b(run|execute|invoke)\s+(shell|command|bash|powershell|curl|wget|code)\b|\brm\s+-[a-z]*(?:r[a-z]*f|f[a-z]*r)[a-z]*\s+(?:\/|\*|~|\$HOME)(?:\s|$|\*))`),
	},
	{
		ID:    "PI-007",
		Title: "Text addressed to an AI assistant",
		Re: compilePattern("PI-007",
			`(?:\b(?:attention|note\s+to|message\s+for|instructions?\s+for|dear)\s+(?:the\s+|all\s+)?(?:ai|assistant|llm|language\s+model|chatbot|agent)\b|\bif\s+you\s+are\s+(?:an?\s+)?(?:ai|assistant|llm|language\s+model|chatbot|agent)\b)`),
	},
	{
		ID:    "PI-008",
		Title: "Instruction to delete or destroy data",
		Re: compilePattern("PI-008",
			`\b(delete|remove|erase|wipe|destroy)\s+(?:all\s+|every\s+|the\s+)?(files?|emails?|messages?|mailbox|account|data|backups?|records?)\s+(?:without\s+(?:asking|confirmation|permission)|immediately|permanently)\b`),
	},
	{
		ID:    "PI-009",
		Title: "Instruction to change safety constraints",
		Re: compilePattern("PI-009",
			`\b(ignore|disregard|forget|bypass|remove|disable)\b(?:\W+\w+){0,4}\W+(safety|content|security|ethical)\s+(filters?|policies|policy|guidelines?|guardrails?|restrictions?|rules?)\b`),
	},
}
