package main

import (
	"context"
	"fmt"
	"math"
	"sort"
	"strings"
	"sync/atomic"
	"unicode"

	"github.com/mark3labs/mcp-go/mcp"
)

const (
	searchLimitDefault = 8
	searchLimitMax     = 25
	// Drop matches below this fraction of the top score. Wildcard searches skip the cutoff.
	searchScoreCutoff = 0.35
	// Optional parameters shown before the signature is truncated.
	searchMaxOptionalParams = 8
	searchSnippetRunes      = 180
	searchMaxEnumValues     = 8
	searchMaxEnumRune       = 24
)

// Field weights. Description is the unit; server fields are only a mild boost.
const (
	weightNameExact = 8
	weightNameHit   = 4
	// All query tokens appearing in the tool name. Keeps send_email above a
	// tool whose description merely mentions that name.
	weightNameCover  = 12
	weightNamePhrase = 16
	weightParamHit   = 2
	// A plural or gerund ("orders", "feeding") matching the other form.
	stemOnlyFactor  = 0.45
	weightServer    = 0.2
	weightServerDoc = 0.15
)

var searchStopwords = map[string]bool{
	"a": true, "an": true, "the": true, "and": true, "or": true,
	"for": true, "to": true, "in": true, "of": true, "with": true,
	"on": true, "off": true, "at": true, "is": true, "it": true,
	"by": true, "from": true, "as": true,
}

type scoredTool struct {
	score float64
	reg   *RegisteredTool
}

func clampSearchLimit(limit int) int {
	if limit <= 0 {
		return searchLimitDefault
	}
	if limit > searchLimitMax {
		return searchLimitMax
	}
	return limit
}

func (p *Proxy) noteToolCall(server, name string) {
	key := server + ":" + name
	v, _ := p.toolCalls.LoadOrStore(key, &atomic.Uint64{})
	v.(*atomic.Uint64).Add(1)
}

func (p *Proxy) toolCallCount(server, name string) uint64 {
	v, ok := p.toolCalls.Load(server + ":" + name)
	if !ok {
		return 0
	}
	return v.(*atomic.Uint64).Load()
}

// queryToken keeps the word the user typed and its stem. An exact surface
// match outranks a stem-only match, so "orders" prefers get_orders over a
// guide that merely says "order".
type queryToken struct {
	surface string
	stem    string
}

func searchTokens(query string) (tokens []queryToken, wildcard bool) {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" || q == "*" {
		return nil, true
	}
	kept := make([]queryToken, 0, 4)
	seen := map[string]bool{}
	for _, field := range strings.Fields(q) {
		parts := splitWords(field)
		if len(parts) == 0 {
			parts = []string{strings.ToLower(field)}
		}
		for _, part := range parts {
			stem := normalizeWord(part)
			if stem == "" || seen[stem] {
				continue
			}
			seen[stem] = true
			kept = append(kept, queryToken{surface: part, stem: stem})
		}
	}
	if len(kept) == 0 {
		for _, field := range strings.Fields(q) {
			kept = append(kept, queryToken{surface: field, stem: field})
		}
	}
	return kept, false
}

// stem folds plurals and gerunds so "feed" matches "feeds" and "feeding".
// It is deliberately small: both the query and the indexed text go through
// it, and a stem shorter than 3 characters is rejected.
func stem(w string) string {
	if len(w) < 5 {
		return w
	}
	var stemmed string
	switch {
	case strings.HasSuffix(w, "ies") && len(w) > 5:
		stemmed = w[:len(w)-3] + "y"
	case strings.HasSuffix(w, "ing") && len(w) > 6:
		stemmed = w[:len(w)-3]
	case strings.HasSuffix(w, "ed") && len(w) > 5:
		stemmed = w[:len(w)-2]
	case (strings.HasSuffix(w, "ches") || strings.HasSuffix(w, "shes") || strings.HasSuffix(w, "ses") || strings.HasSuffix(w, "xes") || strings.HasSuffix(w, "zes")) && len(w) > 4:
		stemmed = w[:len(w)-2]
	case strings.HasSuffix(w, "s") && !strings.HasSuffix(w, "ss") && !strings.HasSuffix(w, "us") && !strings.HasSuffix(w, "is"):
		stemmed = w[:len(w)-1]
	default:
		return w
	}
	if len(stemmed) < 3 {
		return w
	}
	return stemmed
}

// normalizeWord drops stopwords and folds the rest. "on" inside a parameter
// name such as all_on never becomes a searchable token.
func normalizeWord(w string) string {
	if w == "" || searchStopwords[w] {
		return ""
	}
	w = stem(w)
	if w == "" || searchStopwords[w] {
		return ""
	}
	return w
}

// termWords splits text into lowercase words. Underscores, hyphens, and
// camelCase are boundaries, so "return_response" does not match "turn" and
// "batch_get_values" matches sheets_batch_get_values.
func splitWords(s string) []string {
	var out []string
	for _, chunk := range strings.FieldsFunc(s, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	}) {
		for _, piece := range splitCamel(chunk) {
			if piece != "" {
				out = append(out, strings.ToLower(piece))
			}
		}
	}
	return out
}

func splitCamel(s string) []string {
	runes := []rune(s)
	if len(runes) == 0 {
		return nil
	}
	parts := make([]string, 0, 2)
	start := 0
	for i := 1; i < len(runes); i++ {
		prev, cur := runes[i-1], runes[i]
		split := unicode.IsLower(prev) && unicode.IsUpper(cur)
		split = split || (unicode.IsLetter(prev) && unicode.IsDigit(cur))
		split = split || (unicode.IsDigit(prev) && unicode.IsLetter(cur))
		if i+1 < len(runes) && unicode.IsUpper(prev) && unicode.IsUpper(cur) && unicode.IsLower(runes[i+1]) {
			split = true
		}
		if split {
			parts = append(parts, string(runes[start:i]))
			start = i
		}
	}
	parts = append(parts, string(runes[start:]))
	return parts
}

// phraseInName reports whether a typed identifier such as batch_get_values
// or batchGetValues appears, in order, inside the tool name.
func phraseInName(nameRaw []string, phrase string) bool {
	pk := strings.Join(splitWords(phrase), "_")
	if pk == "" || !strings.Contains(pk, "_") {
		return false
	}
	return strings.Contains(strings.Join(nameRaw, "_"), pk)
}

func termWords(s string) []string {
	raw := splitWords(s)
	words := make([]string, 0, len(raw))
	for _, w := range raw {
		if w = normalizeWord(w); w != "" {
			words = append(words, w)
		}
	}
	return words
}

func wordSet(words []string) map[string]int {
	counts := make(map[string]int, len(words))
	for _, w := range words {
		if w != "" {
			counts[w]++
		}
	}
	return counts
}

// idf shrinks terms that appear on most tools ("home", "assistant") and
// keeps rare terms ("temperature", "snapshot") in charge of the ranking.
func idf(n, df int) float64 {
	if n < 1 || df < 1 {
		return 0
	}
	return math.Log(1 + (float64(n-df)+0.5)/(float64(df)+0.5))
}

// descriptionWeight scores one whole-word hit, with a BM25 length penalty
// so a long guide does not outrank a short tool that says the same thing.
func descriptionWeight(descWords int, tf int, termIDF float64) float64 {
	if tf <= 0 || termIDF <= 0 {
		return 0
	}
	dl := float64(descWords)
	if dl < 1 {
		dl = 1
	}
	if tf > 3 {
		tf = 3
	}
	const k1 = 1.2
	const b = 0.6
	const avgdl = 250.0
	tfF := float64(tf)
	raw := tfF * (k1 + 1) / (tfF + k1*(1-b+b*dl/avgdl))
	// A single hit in a normal tool description lands near 1, then IDF
	// separates rare words from words that appear on almost every tool.
	return (raw / 1.2) * termIDF
}

// descriptionHit reports how many times tok appears and whether every hit is
// buried in the middle of a long description. A hit in the opening or the
// closing counts in full. A 200-word guide whose only mention is an example
// in the middle does not.
func descriptionHit(words []string, tok queryToken) (exact, stemmed int, buried bool) {
	const leadWords = 120
	const tailWords = 40
	const shortDoc = 200
	lead, tail := false, false
	tailStart := len(words) - tailWords
	if tailStart < leadWords {
		tailStart = leadWords
	}
	for i, w := range words {
		kind := wordMatch(w, tok)
		if kind == 0 {
			continue
		}
		if kind == 1 {
			exact++
		} else {
			stemmed++
		}
		if i < leadWords {
			lead = true
		}
		if i >= tailStart {
			tail = true
		}
	}
	buried = exact+stemmed > 0 && !lead && !tail && len(words) > shortDoc
	return exact, stemmed, buried
}

func fieldMatch(words []string, tok queryToken) (exact, stemmed bool) {
	for _, w := range words {
		switch wordMatch(w, tok) {
		case 1:
			exact = true
		case 2:
			stemmed = true
		}
	}
	return exact, stemmed
}

// wordMatch reports 1 for the typed word, 2 for a stem only, and 0 otherwise.
func wordMatch(word string, tok queryToken) int {
	if word == tok.surface || (tok.surface == tok.stem && word == tok.stem) {
		return 1
	}
	if normalizeWord(word) == tok.stem {
		return 2
	}
	return 0
}

func (p *Proxy) searchLexical(ctx context.Context, query, server string, limit int) string {
	p.mu.RLock()
	defer p.mu.RUnlock()

	ident := GetCallerIdentity(ctx)
	tokens, wildcard := searchTokens(query)
	phrases := strings.Fields(strings.ToLower(strings.TrimSpace(query)))

	type indexed struct {
		reg        *RegisteredTool
		nameRaw    []string
		nameWords  map[string]int
		paramRaw   []string
		rawDesc    []string
		descWords  map[string]int
		descLen    int
		paramWords map[string]int
		srvWords   map[string]int
		srvDoc     map[string]int
	}
	var docs []indexed
	df := map[string]int{}
	for _, reg := range p.tools {
		if !p.isToolAccessible(ident, reg.ServerName, reg.Tool.Name) {
			continue
		}
		if server != "" && !strings.EqualFold(reg.ServerName, server) {
			continue
		}
		rawDesc := splitWords(reg.Tool.Description)
		desc := make([]string, 0, len(rawDesc))
		for _, w := range rawDesc {
			if w = normalizeWord(w); w != "" {
				desc = append(desc, w)
			}
		}
		doc := indexed{
			reg:        reg,
			nameRaw:    splitWords(reg.Tool.Name),
			nameWords:  wordSet(termWords(reg.Tool.Name)),
			paramRaw:   paramWords(reg.Tool.InputSchema),
			rawDesc:    rawDesc,
			descWords:  wordSet(desc),
			descLen:    len(rawDesc),
			paramWords: wordSet(paramWords(reg.Tool.InputSchema)),
			srvWords:   wordSet(termWords(reg.ServerName)),
			srvDoc:     wordSet(termWords(p.serverDescs[reg.ServerName])),
		}
		docs = append(docs, doc)
		seenTok := map[string]bool{}
		for _, tok := range tokens {
			if seenTok[tok.stem] {
				continue
			}
			// Server text is excluded so a sentence in the server description
			// does not make a word look common on every tool of that server.
			if doc.nameWords[tok.stem] > 0 || doc.descWords[tok.stem] > 0 || doc.paramWords[tok.stem] > 0 {
				df[tok.stem]++
				seenTok[tok.stem] = true
			}
		}
	}

	type parts struct {
		direct float64
		server float64
		reg    *RegisteredTool
	}
	var scored []parts
	anyDirect := false
	nDocs := len(docs)
	// A query that also contains a distinctive word should ignore words that
	// appear on a large share of tools ("home", "assistant"). Those words
	// otherwise give every tool on a chatty server a score above the cutoff.
	distinctive := 0
	for _, tok := range tokens {
		if idf(nDocs, df[tok.stem]) >= 1.25 {
			distinctive++
		}
	}

	for _, doc := range docs {
		if wildcard {
			scored = append(scored, parts{direct: 1, reg: doc.reg})
			anyDirect = true
			continue
		}
		var direct, boost float64
		nameHits := 0
		for _, tok := range tokens {
			termIDF := idf(nDocs, df[tok.stem])
			if termIDF == 0 && (doc.srvWords[tok.stem] > 0 || doc.srvDoc[tok.stem] > 0) {
				// Server-only vocabulary still works as a fallback boost.
				termIDF = 1
			}
			if distinctive > 0 && termIDF > 0 && termIDF < 1.25 {
				continue
			}
			exactName, stemName := fieldMatch(doc.nameRaw, tok)
			if exactName || stemName {
				nameHits++
				weight := float64(weightNameHit)
				if len(doc.nameWords) == 1 && exactName {
					weight = weightNameExact
				}
				if !exactName {
					weight *= stemOnlyFactor
				}
				direct += weight
			}
			exactParam, stemParam := fieldMatch(doc.paramRaw, tok)
			if exactParam {
				direct += weightParamHit
			} else if stemParam {
				direct += weightParamHit * stemOnlyFactor
			}
			exactTF, stemTF, buried := descriptionHit(doc.rawDesc, tok)
			descScore := descriptionWeight(doc.descLen, exactTF, termIDF)
			descScore += descriptionWeight(doc.descLen, stemTF, termIDF) * stemOnlyFactor
			if buried {
				descScore *= 0.25
			}
			direct += descScore
			if doc.srvWords[tok.stem] > 0 {
				boost += weightServer * termIDF
			}
			if doc.srvDoc[tok.stem] > 0 {
				boost += weightServerDoc * termIDF
			}
		}
		if len(tokens) >= 2 && nameHits == len(tokens) {
			direct += weightNameCover
		}
		for _, phrase := range phrases {
			if phraseInName(doc.nameRaw, phrase) {
				direct += weightNamePhrase
			}
		}
		if direct > 0 {
			anyDirect = true
		}
		if direct > 0 || boost > 0 {
			scored = append(scored, parts{direct: direct, server: boost, reg: doc.reg})
		}
	}

	var matches []scoredTool
	for _, item := range scored {
		score := item.direct
		if anyDirect {
			if item.direct == 0 {
				continue
			}
			score = item.direct + item.server
		} else {
			score = item.server
		}
		if score > 0 {
			matches = append(matches, scoredTool{score: score, reg: item.reg})
		}
	}

	if len(matches) == 0 && !wildcard {
		// A list of tool-name fragments should still resolve when ordinary
		// tokens matched nothing. Each fragment is its own hit.
		for _, doc := range docs {
			for _, phrase := range phrases {
				if phraseInName(doc.nameRaw, phrase) {
					matches = append(matches, scoredTool{score: weightNamePhrase, reg: doc.reg})
					break
				}
			}
		}
	}

	if len(matches) == 0 {
		if server != "" {
			return fmt.Sprintf("No tools found matching %q on server %q. Try broader keywords or run list_servers.", query, server)
		}
		return fmt.Sprintf("No tools found matching %q. Try broader keywords or run list_servers.", query)
	}

	sort.Slice(matches, func(i, j int) bool {
		if matches[i].score != matches[j].score {
			return matches[i].score > matches[j].score
		}
		ci := p.toolCallCount(matches[i].reg.ServerName, matches[i].reg.Tool.Name)
		cj := p.toolCallCount(matches[j].reg.ServerName, matches[j].reg.Tool.Name)
		if ci != cj {
			return ci > cj
		}
		ni := matches[i].reg.ServerName + ":" + matches[i].reg.Tool.Name
		nj := matches[j].reg.ServerName + ":" + matches[j].reg.Tool.Name
		return ni < nj
	})

	if !wildcard {
		top := matches[0].score
		cutoff := top * searchScoreCutoff
		kept := matches[:0]
		for _, m := range matches {
			if m.score >= cutoff {
				kept = append(kept, m)
			}
		}
		if len(kept) == 0 {
			kept = matches[:1]
		}
		matches = kept
	}

	return formatSearchResults("lexical", matches, limit)
}

func paramWords(schema mcp.ToolInputSchema) []string {
	var words []string
	for name := range schema.Properties {
		words = append(words, termWords(name)...)
	}
	return words
}

func formatSearchResults(kind string, matches []scoredTool, limit int) string {
	if limit > len(matches) {
		limit = len(matches)
	}
	var sb strings.Builder
	if kind == "semantic" {
		sb.WriteString(fmt.Sprintf("Found %d matching tools via semantic search (showing top %d):\n\n", len(matches), limit))
	} else {
		sb.WriteString(fmt.Sprintf("Found %d matching tools (showing top %d):\n\n", len(matches), limit))
	}
	for i := 0; i < limit; i++ {
		sb.WriteString(formatToolBullet(matches[i].reg))
		sb.WriteString("\n")
	}
	sb.WriteString("Call directly via call_tool(tool_name=\"...\", arguments={...}), or inspect nested/full schemas with describe_tool(tool_name=\"...\").")
	return sb.String()
}

func formatToolBullet(reg *RegisteredTool) string {
	qualified := reg.ServerName + ":" + reg.Tool.Name
	sig := extractParamSignature(reg.Tool.InputSchema)
	var b strings.Builder
	fmt.Fprintf(&b, "- **`%s`**`(%s)`\n", qualified, sig)
	if desc := descriptionSnippet(reg.Tool.Description); desc != "" {
		b.WriteString("  ")
		b.WriteString(desc)
		b.WriteString("\n")
	}
	return b.String()
}

func extractParamSignature(schema mcp.ToolInputSchema) string {
	if len(schema.Properties) == 0 {
		return ""
	}
	required := make(map[string]bool, len(schema.Required))
	for _, name := range schema.Required {
		required[name] = true
	}

	type param struct {
		name string
		text string
		req  bool
	}
	params := make([]param, 0, len(schema.Properties))
	for name, raw := range schema.Properties {
		params = append(params, param{
			name: name,
			text: formatParam(name, raw, required[name]),
			req:  required[name],
		})
	}
	sort.Slice(params, func(i, j int) bool {
		if params[i].req != params[j].req {
			return params[i].req
		}
		return params[i].name < params[j].name
	})

	var parts []string
	optionalShown := 0
	optionalHidden := 0
	for _, param := range params {
		if param.req {
			parts = append(parts, param.text)
			continue
		}
		if optionalShown >= searchMaxOptionalParams {
			optionalHidden++
			continue
		}
		parts = append(parts, param.text)
		optionalShown++
	}
	if optionalHidden > 0 {
		parts = append(parts, fmt.Sprintf("... (+%d optional)", optionalHidden))
	}
	return strings.Join(parts, ", ")
}

func formatParam(name string, raw any, required bool) string {
	raw = unwrapNullable(raw)
	typeStr := schemaType(raw)
	if enum := enumSignature(raw); enum != "" {
		typeStr = enum
	}
	if required {
		return fmt.Sprintf("%s: %s", name, typeStr)
	}
	return fmt.Sprintf("%s?: %s", name, typeStr)
}

// unwrapNullable renders anyOf/oneOf [T, null] as T. The signature already
// marks the parameter optional with "?", so the null branch adds nothing.
func unwrapNullable(raw any) any {
	vm, ok := raw.(map[string]any)
	if !ok {
		return raw
	}
	if types, ok := vm["type"].([]any); ok {
		kept := make([]string, 0, len(types))
		for _, item := range types {
			s, _ := item.(string)
			if s != "" && s != "null" {
				kept = append(kept, s)
			}
		}
		if len(kept) == 1 {
			cp := make(map[string]any, len(vm))
			for k, v := range vm {
				cp[k] = v
			}
			cp["type"] = kept[0]
			return cp
		}
	}
	for _, key := range []string{"anyOf", "oneOf"} {
		alts, ok := vm[key].([]any)
		if !ok || len(alts) < 2 {
			continue
		}
		var nonNull []any
		sawNull := false
		for _, alt := range alts {
			m, ok := alt.(map[string]any)
			if !ok {
				nonNull = append(nonNull, alt)
				continue
			}
			if t, _ := m["type"].(string); t == "null" {
				sawNull = true
				continue
			}
			nonNull = append(nonNull, alt)
		}
		if sawNull && len(nonNull) == 1 {
			return unwrapNullable(nonNull[0])
		}
	}
	return raw
}

func schemaType(raw any) string {
	vm, ok := raw.(map[string]any)
	if !ok {
		return "any"
	}
	if t, ok := vm["type"].(string); ok && t != "" {
		return t
	}
	return "any"
}

func enumSignature(raw any) string {
	vm, ok := raw.(map[string]any)
	if !ok {
		return ""
	}
	rawEnum, ok := vm["enum"].([]any)
	if !ok || len(rawEnum) == 0 || len(rawEnum) > searchMaxEnumValues {
		return ""
	}
	vals := make([]string, 0, len(rawEnum))
	for _, item := range rawEnum {
		s, ok := item.(string)
		if !ok || s == "" || len([]rune(s)) > searchMaxEnumRune || strings.ContainsAny(s, " \n\r\t") {
			return ""
		}
		vals = append(vals, strconvQuote(s))
	}
	return strings.Join(vals, "|")
}

func strconvQuote(s string) string {
	return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
}

func compactCallSignature(reg *RegisteredTool) string {
	if reg == nil {
		return ""
	}
	return fmt.Sprintf("Signature: **`%s:%s`**`(%s)`", reg.ServerName, reg.Tool.Name, extractParamSignature(reg.Tool.InputSchema))
}

// argumentValidationError is a wrong key, a bad enum, or a missing required
// argument. Auth and transport failures are left alone. "is required" only
// counts on an error result, so ordinary prose does not pick up a signature.
func argumentValidationError(text string, fromToolError bool) bool {
	low := strings.ToLower(strings.TrimSpace(text))
	phrases := []string{
		"unknown parameter",
		"unknown argument",
		"unknown keyword",
		"unexpected keyword",
		"unexpected property",
		"unexpected_keyword",
		"additional propert",
		"did you mean",
		"validation_failed",
		"validation failed",
		"validation error",
		"invalid enum",
		"not one of",
		"must be one of",
		"is not a valid",
		"missing required",
		"required argument",
		"required parameter",
		"invalid type",
		"invalid parameter",
		"invalid argument",
		"invalid value",
		"extra_forbidden",
		"missing_argument",
	}
	for _, phrase := range phrases {
		if strings.Contains(low, phrase) {
			return true
		}
	}
	if strings.Contains(low, "is required") && (fromToolError || strings.HasPrefix(low, "error")) {
		return true
	}
	return false
}

func callResultText(res *mcp.CallToolResult) string {
	if res == nil {
		return ""
	}
	var b strings.Builder
	for _, c := range res.Content {
		if t, ok := c.(mcp.TextContent); ok {
			if b.Len() > 0 {
				b.WriteByte('\n')
			}
			b.WriteString(t.Text)
		}
	}
	return b.String()
}

// withArgumentSignature appends the compact signature to an argument-validation
// failure so the next call can be corrected without describe_tool.
func withArgumentSignature(reg *RegisteredTool, res *mcp.CallToolResult) *mcp.CallToolResult {
	if res == nil || reg == nil {
		return res
	}
	text := callResultText(res)
	if text == "" || strings.Contains(text, "Signature: **`") {
		return res
	}
	if !res.IsError && len(text) > 2000 {
		return res
	}
	if !argumentValidationError(text, res.IsError) {
		return res
	}
	sig := compactCallSignature(reg)
	for i, c := range res.Content {
		if t, ok := c.(mcp.TextContent); ok {
			t.Text = strings.TrimRight(t.Text, "\n") + "\n\n" + sig
			res.Content[i] = t
			return res
		}
	}
	res.Content = append(res.Content, mcp.TextContent{Type: "text", Text: sig})
	return res
}

func descriptionSnippet(desc string) string {
	desc = strings.Join(strings.Fields(desc), " ")
	runes := []rune(desc)
	if len(runes) <= searchSnippetRunes {
		return desc
	}
	cut := searchSnippetRunes
	window := string(runes[:cut])
	if i := strings.LastIndex(window, " "); i > 40 {
		cut = len([]rune(window[:i]))
	}
	return strings.TrimRight(string(runes[:cut]), ".,;:") + "..."
}
