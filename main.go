package main

import (
	"archive/zip"
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

// ─── Exit codes ──────────────────────────────────────────────────────────────

const (
	exitOK          = 0
	exitBadArgs     = 1
	exitApktoolFail = 2
	exitScanFail    = 3
)

// ─── ANSI colours ────────────────────────────────────────────────────────────

const (
	colReset   = "\033[0m"
	colRed     = "\033[31m"
	colGreen   = "\033[32m"
	colYellow  = "\033[33m"
	colBlue    = "\033[34m"
	colMagenta = "\033[35m"
	colCyan    = "\033[36m"
	colBold    = "\033[1m"
	colDim     = "\033[2m"
)

// ─── Category metadata ──────────────────────────────────────────────────────

type Category struct {
	Name   string
	Icon   string
	Tag    string
	Colour string
}

var categories = map[string]Category{
	"HTTPS_URL":        {Name: "HTTPS_URL", Icon: "🔒", Tag: "SECURE", Colour: colGreen},
	"HTTP_URL":         {Name: "HTTP_URL", Icon: "⚠️ ", Tag: "INSECURE", Colour: colRed},
	"WEBSOCKET":        {Name: "WEBSOCKET", Icon: "🔌", Tag: "", Colour: colCyan},
	"FTP":              {Name: "FTP", Icon: "📁", Tag: "", Colour: colBlue},
	"DEEP_LINK":        {Name: "DEEP_LINK", Icon: "🔗", Tag: "", Colour: colMagenta},
	"CONTENT_URI":      {Name: "CONTENT_URI", Icon: "📦", Tag: "", Colour: colBlue},
	"FILE_URI":         {Name: "FILE_URI", Icon: "📄", Tag: "", Colour: colDim},
	"DATA_URI":         {Name: "DATA_URI", Icon: "💾", Tag: "", Colour: colDim},
	"API_ENDPOINT":     {Name: "API_ENDPOINT", Icon: "🌐", Tag: "", Colour: colCyan},
	"GRAPHQL":          {Name: "GRAPHQL", Icon: "⬡ ", Tag: "", Colour: colMagenta},
	"S3_BUCKET":        {Name: "S3_BUCKET", Icon: "☁️ ", Tag: "AWS", Colour: colYellow},
	"FIREBASE_URL":     {Name: "FIREBASE_URL", Icon: "🔥", Tag: "FIREBASE", Colour: colYellow},
	"CLOUD_URL":        {Name: "CLOUD_URL", Icon: "☁️ ", Tag: "CLOUD", Colour: colYellow},
	"CDN_URL":          {Name: "CDN_URL", Icon: "⚡", Tag: "", Colour: colCyan},
	"TRACKING_URL":     {Name: "TRACKING_URL", Icon: "📊", Tag: "ANALYTICS", Colour: colDim},
	"GOOGLE_MAPS_KEY":  {Name: "GOOGLE_MAPS_KEY", Icon: "🗺️ ", Tag: "SENSITIVE", Colour: colRed},
	"AWS_KEY":          {Name: "AWS_KEY", Icon: "🔑", Tag: "SENSITIVE", Colour: colRed},
	"API_KEY":          {Name: "API_KEY", Icon: "🔑", Tag: "SENSITIVE", Colour: colRed},
	"SECRET":           {Name: "SECRET", Icon: "🔐", Tag: "SENSITIVE", Colour: colRed},
	"PASSWORD":         {Name: "PASSWORD", Icon: "🔐", Tag: "SENSITIVE", Colour: colRed},
	"PRIVATE_KEY":      {Name: "PRIVATE_KEY", Icon: "🔐", Tag: "CRITICAL", Colour: colRed},
	"BEARER_TOKEN":     {Name: "BEARER_TOKEN", Icon: "🎫", Tag: "SENSITIVE", Colour: colRed},
	"JWT":              {Name: "JWT", Icon: "🪪", Tag: "SENSITIVE", Colour: colRed},
	"DB_CONNECTION":    {Name: "DB_CONNECTION", Icon: "🗄️ ", Tag: "SENSITIVE", Colour: colRed},
	"OAUTH_ENDPOINT":   {Name: "OAUTH_ENDPOINT", Icon: "🔓", Tag: "", Colour: colYellow},
	"REDIRECT_URI":     {Name: "REDIRECT_URI", Icon: "↩️ ", Tag: "", Colour: colYellow},
	"BASE_URL":         {Name: "BASE_URL", Icon: "🏠", Tag: "", Colour: colBlue},
	"APP_ID":           {Name: "APP_ID", Icon: "🆔", Tag: "", Colour: colBlue},
	"PACKAGE_NAME":     {Name: "PACKAGE_NAME", Icon: "📦", Tag: "", Colour: colDim},
	"EMAIL":            {Name: "EMAIL", Icon: "📧", Tag: "", Colour: colDim},
	"IP_ADDRESS":       {Name: "IP_ADDRESS", Icon: "🖥️ ", Tag: "INTERNAL", Colour: colYellow},
	"IP_PUBLIC":        {Name: "IP_PUBLIC", Icon: "🌐", Tag: "", Colour: colCyan},
	"HARDCODED_DOMAIN": {Name: "HARDCODED_DOMAIN", Icon: "🌍", Tag: "", Colour: colBlue},
}

// Category display order for the report
var categoryOrder = []string{
	// ── URLs ──
	"HTTPS_URL", "HTTP_URL", "WEBSOCKET", "FTP",
	"DEEP_LINK", "CONTENT_URI", "FILE_URI", "DATA_URI",
	// ── Endpoints ──
	"API_ENDPOINT", "GRAPHQL",
	// ── Cloud & Infra ──
	"S3_BUCKET", "FIREBASE_URL", "CLOUD_URL", "CDN_URL", "TRACKING_URL",
	// ── Secrets & Keys ──
	"GOOGLE_MAPS_KEY", "AWS_KEY", "API_KEY", "SECRET", "PASSWORD",
	"PRIVATE_KEY", "BEARER_TOKEN", "JWT", "DB_CONNECTION",
	// ── Auth ──
	"OAUTH_ENDPOINT", "REDIRECT_URI", "BASE_URL", "APP_ID",
	// ── Misc ──
	"PACKAGE_NAME", "EMAIL", "IP_ADDRESS", "IP_PUBLIC", "HARDCODED_DOMAIN",
}

// ─── Patterns ────────────────────────────────────────────────────────────────

// Pattern defines a regex to match and a label to categorise the match.
// Patterns with PostClean=true will have trailing junk stripped from matches.
type Pattern struct {
	Label     string
	Regex     *regexp.Regexp
	PostClean bool // strip trailing punctuation/quotes from match
}

// urlChars is the common character class for URL bodies.
const urlChars = `[a-zA-Z0-9\-._~:/?#\[\]@!$&'()*+,;=%]`

// Patterns ordered from most specific → generic fallback.
// More specific patterns MUST come before generic URL catchers.
var patterns = []Pattern{

	// ══════════════════════════════════════════════════════════════════════
	// CLOUD SERVICE URLs (most specific, match before generic HTTP/HTTPS)
	// ══════════════════════════════════════════════════════════════════════

	// AWS S3 — virtual-hosted & path-style & s3:// protocol
	{"S3_BUCKET", regexp.MustCompile(`https?://[a-zA-Z0-9.\-]+\.s3[.\-](?:us|eu|ap|sa|ca|me|af|cn)[a-zA-Z0-9.\-/]*`), true},
	{"S3_BUCKET", regexp.MustCompile(`https?://s3[.\-](?:us|eu|ap|sa|ca|me|af|cn)[a-zA-Z0-9.\-]+\.amazonaws\.com/[^\s"']+`), true},
	{"S3_BUCKET", regexp.MustCompile(`https?://[a-zA-Z0-9.\-]+\.s3\.amazonaws\.com[^\s"']*`), true},
	{"S3_BUCKET", regexp.MustCompile(`s3://[a-zA-Z0-9.\-/]+`), true},

	// Firebase — multiple Firebase services
	{"FIREBASE_URL", regexp.MustCompile(`https?://[a-zA-Z0-9\-]+\.firebaseio\.com[^\s"']*`), true},
	{"FIREBASE_URL", regexp.MustCompile(`https?://[a-zA-Z0-9\-]+\.firebaseapp\.com[^\s"']*`), true},
	{"FIREBASE_URL", regexp.MustCompile(`https?://[a-zA-Z0-9\-]+\.firebase\.google\.com[^\s"']*`), true},
	{"FIREBASE_URL", regexp.MustCompile(`https?://[a-zA-Z0-9\-]+\.cloudfunctions\.net[^\s"']*`), true},
	{"FIREBASE_URL", regexp.MustCompile(`https?://firebasestorage\.googleapis\.com[^\s"']*`), true},
	{"FIREBASE_URL", regexp.MustCompile(`gs://[a-zA-Z0-9.\-]+\.appspot\.com[^\s"']*`), true},

	// Cloud provider URLs
	{"CLOUD_URL", regexp.MustCompile(`https?://[a-zA-Z0-9.\-]+\.amazonaws\.com[^\s"']*`), true},
	{"CLOUD_URL", regexp.MustCompile(`https?://[a-zA-Z0-9.\-]+\.cloudfront\.net[^\s"']*`), true},
	{"CLOUD_URL", regexp.MustCompile(`https?://[a-zA-Z0-9.\-]+\.azure[a-zA-Z]*\.(com|net)[^\s"']*`), true},
	{"CLOUD_URL", regexp.MustCompile(`https?://[a-zA-Z0-9.\-]+\.blob\.core\.windows\.net[^\s"']*`), true},
	{"CLOUD_URL", regexp.MustCompile(`https?://[a-zA-Z0-9.\-]+\.herokuapp\.com[^\s"']*`), true},
	{"CLOUD_URL", regexp.MustCompile(`https?://[a-zA-Z0-9.\-]+\.vercel\.app[^\s"']*`), true},
	{"CLOUD_URL", regexp.MustCompile(`https?://[a-zA-Z0-9.\-]+\.netlify\.app[^\s"']*`), true},
	{"CLOUD_URL", regexp.MustCompile(`https?://[a-zA-Z0-9.\-]+\.ngrok\.(io|app)[^\s"']*`), true},
	{"CLOUD_URL", regexp.MustCompile(`https?://[a-zA-Z0-9.\-]+\.supabase\.co[^\s"']*`), true},
	{"CLOUD_URL", regexp.MustCompile(`https?://[a-zA-Z0-9.\-]+\.appspot\.com[^\s"']*`), true},

	// CDN URLs
	{"CDN_URL", regexp.MustCompile(`https?://cdn[.\-][a-zA-Z0-9.\-]+\.[a-z]{2,}[^\s"']*`), true},
	{"CDN_URL", regexp.MustCompile(`https?://[a-zA-Z0-9.\-]+\.akamai(hd|edge)?\.net[^\s"']*`), true},
	{"CDN_URL", regexp.MustCompile(`https?://[a-zA-Z0-9.\-]+\.fastly\.net[^\s"']*`), true},
	{"CDN_URL", regexp.MustCompile(`https?://[a-zA-Z0-9.\-]+\.cloudflare\.com[^\s"']*`), true},
	{"CDN_URL", regexp.MustCompile(`https?://[a-zA-Z0-9.\-]+\.gstatic\.com[^\s"']*`), true},
	{"CDN_URL", regexp.MustCompile(`https?://[a-zA-Z0-9.\-]+\.imgix\.net[^\s"']*`), true},

	// Tracking / analytics URLs
	{"TRACKING_URL", regexp.MustCompile(`https?://[a-zA-Z0-9.\-]*(?:analytics|tracking|telemetry|metrics|segment|mixpanel|amplitude|crashlytics|sentry|bugsnag|newrelic|datadog|appsflyer|adjust|branch|kochava|singular)[a-zA-Z0-9.\-]*\.[a-z]{2,}[^\s"']*`), true},
	{"TRACKING_URL", regexp.MustCompile(`https?://www\.google-analytics\.com[^\s"']*`), true},
	{"TRACKING_URL", regexp.MustCompile(`https?://[a-zA-Z0-9.\-]+\.doubleclick\.net[^\s"']*`), true},
	{"TRACKING_URL", regexp.MustCompile(`https?://graph\.facebook\.com[^\s"']*`), true},

	// ══════════════════════════════════════════════════════════════════════
	// DATABASE CONNECTION STRINGS (before generic URLs)
	// ══════════════════════════════════════════════════════════════════════

	{"DB_CONNECTION", regexp.MustCompile(`(?i)(?:jdbc|mongodb|mongodb\+srv|postgres(?:ql)?|mysql|mariadb|redis|rediss|amqp|amqps|mssql)://[^\s"']{5,}`), true},

	// ══════════════════════════════════════════════════════════════════════
	// PROTOCOL-SPECIFIC URLs (before generic HTTP catch-all)
	// ══════════════════════════════════════════════════════════════════════

	{"WEBSOCKET", regexp.MustCompile(`wss?://[a-zA-Z0-9\-._~:/?#@!$&'()*+,;=%]+`), true},
	{"FTP", regexp.MustCompile(`ftps?://[a-zA-Z0-9\-._~:/?#@!$&'()*+,;=%]+`), true},
	{"CONTENT_URI", regexp.MustCompile(`content://[a-zA-Z0-9\-._~/]+`), true},
	{"FILE_URI", regexp.MustCompile(`file:///[a-zA-Z0-9\-._~/]+`), true},
	{"DATA_URI", regexp.MustCompile(`data:[a-zA-Z0-9]+/[a-zA-Z0-9\-+.]+;base64,[a-zA-Z0-9+/=]{20,}`), false},

	// ══════════════════════════════════════════════════════════════════════
	// CONFIG-STYLE URL ASSIGNMENTS (before generic URL, so labeled specially)
	// ══════════════════════════════════════════════════════════════════════

	{"REDIRECT_URI", regexp.MustCompile(`(?i)(?:redirect[_-]?uri|redirect[_-]?url|callback[_-]?url)\s*[=:]\s*["']?https?://[^\s"'&]+["']?`), true},
	{"BASE_URL", regexp.MustCompile(`(?i)(?:base[_.]?url|BASE_URL|server[_.]?url|api[_.]?url|endpoint[_.]?url|backend[_.]?url|host[_.]?url)\s*[=:]\s*["']?https?://[^\s"']+["']?`), true},

	// ══════════════════════════════════════════════════════════════════════
	// GENERIC HTTP(S) URLS (broad catchers)
	// ══════════════════════════════════════════════════════════════════════

	// HTTPS with minimum 8 chars after scheme (avoids very short false positives)
	{"HTTPS_URL", regexp.MustCompile(`https://[a-zA-Z0-9]` + urlChars + `{7,}`), true},
	// HTTP (insecure, flagged separately)
	{"HTTP_URL", regexp.MustCompile(`http://[a-zA-Z0-9]` + urlChars + `{7,}`), true},

	// ══════════════════════════════════════════════════════════════════════
	// API ENDPOINTS & GRAPHQL
	// ══════════════════════════════════════════════════════════════════════

	// GraphQL endpoints
	{"GRAPHQL", regexp.MustCompile(`(?i)(?:https?://)?[a-zA-Z0-9.\-]+(?::\d+)?/graphql[^\s"']*`), true},
	{"GRAPHQL", regexp.MustCompile(`(?i)["'](?:query|mutation|subscription)\s*\{`), false},
	{"GRAPHQL", regexp.MustCompile(`(?i)["'](?:query|mutation)\s+[A-Z][a-zA-Z]+`), false},

	// REST API paths — match /api/v1/..., /v2/..., /rest/...
	{"API_ENDPOINT", regexp.MustCompile(`(?i)/api/v?\d+/[a-zA-Z0-9/_\-\.]+`), false},
	{"API_ENDPOINT", regexp.MustCompile(`(?i)/v[1-9]\d*/[a-zA-Z0-9/_\-\.]{3,}`), false},
	{"API_ENDPOINT", regexp.MustCompile(`(?i)/rest/[a-zA-Z0-9/_\-\.]{3,}`), false},

	// ══════════════════════════════════════════════════════════════════════
	// DEEP LINKS (custom schemes — EXCLUDE http, https, ftp, ws, etc.)
	// ══════════════════════════════════════════════════════════════════════

	// Match schemes like myapp://, fb://, spotify://, etc.
	// Explicitly exclude known schemes handled above to prevent duplicates
	{"DEEP_LINK", regexp.MustCompile(`(?i)(?:fb|twitter|instagram|snapchat|tiktok|spotify|whatsapp|telegram|viber|line|kakao|wechat|pinterest|linkedin|youtube|vnd\.[a-zA-Z0-9.\-]+|com\.[a-zA-Z0-9.\-]+)://[^\s"']{2,}`), true},
	// Generic custom scheme — broad catch-all, known schemes filtered out in processMatch
	{"DEEP_LINK", regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+\-.]{1,15}://[^\s"']{4,}`), true},

	// ══════════════════════════════════════════════════════════════════════
	// SECRETS, KEYS & TOKENS
	// ══════════════════════════════════════════════════════════════════════

	// Google API keys (always 39 chars, start with AIza)
	{"GOOGLE_MAPS_KEY", regexp.MustCompile(`AIza[a-zA-Z0-9_\-]{35}`), false},

	// AWS access keys (always start with AKIA, 20 chars total)
	{"AWS_KEY", regexp.MustCompile(`AKIA[A-Z0-9]{16}`), false},
	// AWS secret keys (40 chars base64-ish, often assigned)
	{"AWS_KEY", regexp.MustCompile(`(?i)(?:aws[_-]?secret|secret[_-]?access[_-]?key)\s*[=:]\s*["']?[a-zA-Z0-9/+=]{40}["']?`), false},

	// Generic API keys — require key=value pattern to reduce false positives
	{"API_KEY", regexp.MustCompile(`(?i)(?:api[_\-]?key|apikey|x[_\-]api[_\-]key|access[_\-]?key)\s*[=:]\s*["']?[a-zA-Z0-9_\-]{16,}["']?`), false},
	// API key in smali (const-string with "api_key" nearby)
	{"API_KEY", regexp.MustCompile(`(?i)["'](?:api[_\-]?key|x[_\-]?api[_\-]?key)["']\s*[,:]?\s*["'][a-zA-Z0-9_\-]{16,}["']`), false},

	// Secrets — require key=value pattern, minimum length to reduce FPs
	{"SECRET", regexp.MustCompile(`(?i)(?:client[_\-]?secret|app[_\-]?secret|secret[_\-]?key)\s*[=:]\s*["']?[a-zA-Z0-9_\-]{8,}["']?`), false},
	{"SECRET", regexp.MustCompile(`(?i)["'](?:client[_\-]?secret|app[_\-]?secret)["']\s*[,:]?\s*["'][a-zA-Z0-9_\-]{8,}["']`), false},

	// Passwords — require key=value pattern
	{"PASSWORD", regexp.MustCompile(`(?i)(?:password|passwd|pwd)\s*[=:]\s*["'][^"']{4,}["']`), false},
	{"PASSWORD", regexp.MustCompile(`(?i)["'](?:password|passwd|pwd)["']\s*[=:,]\s*["'][^"']{4,}["']`), false},

	// Private keys (PEM headers)
	{"PRIVATE_KEY", regexp.MustCompile(`-----BEGIN\s+(?:RSA\s+)?(?:PRIVATE|EC|DSA)\s+KEY-----`), false},

	// Bearer tokens (Authorization header value)
	{"BEARER_TOKEN", regexp.MustCompile(`(?i)Bearer\s+[a-zA-Z0-9\-._~+/]{20,}`), false},

	// JSON Web Tokens (3 base64url dot-separated parts)
	{"JWT", regexp.MustCompile(`eyJ[a-zA-Z0-9_\-]{10,}\.eyJ[a-zA-Z0-9_\-]{10,}\.[a-zA-Z0-9_\-]{10,}`), false},

	// ══════════════════════════════════════════════════════════════════════
	// OAUTH / AUTH
	// ══════════════════════════════════════════════════════════════════════

	// OAuth endpoints — must look like a URL path or URL, not just a random word
	{"OAUTH_ENDPOINT", regexp.MustCompile(`(?i)https?://[^\s"']*(?:/oauth|/authorize|/token|/auth/)[^\s"']*`), true},
	{"OAUTH_ENDPOINT", regexp.MustCompile(`(?i)(?:/oauth2?/(?:authorize|token|callback|consent|revoke|userinfo|jwks|\.well-known))[^\s"']*`), false},
	{"OAUTH_ENDPOINT", regexp.MustCompile(`(?i)(?:/\.well-known/openid-configuration|/\.well-known/oauth-authorization-server)[^\s"']*`), false},

	// App / Client IDs — require key=value assignment
	{"APP_ID", regexp.MustCompile(`(?i)(?:app[_\-]?id|client[_\-]?id|application[_\-]?id)\s*[=:]\s*["']?[a-zA-Z0-9._\-]{6,}["']?`), false},

	// ══════════════════════════════════════════════════════════════════════
	// ANDROID-SPECIFIC
	// ══════════════════════════════════════════════════════════════════════

	// Package names in smali — e.g. Lcom/example/app/MainActivity;
	{"PACKAGE_NAME", regexp.MustCompile(`L(?:com|org|net|io|me|co)/[a-zA-Z0-9/]+;`), false},

	// ══════════════════════════════════════════════════════════════════════
	// MISC
	// ══════════════════════════════════════════════════════════════════════

	// Emails — standard RFC-ish pattern
	{"EMAIL", regexp.MustCompile(`[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,6}`), false},

	// Private/internal IPs (RFC 1918 + loopback)
	{"IP_ADDRESS", regexp.MustCompile(`\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3})\b`), false},
	{"IP_ADDRESS", regexp.MustCompile(`\b(?:172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b`), false},
	{"IP_ADDRESS", regexp.MustCompile(`\b(?:192\.168\.\d{1,3}\.\d{1,3})\b`), false},
	{"IP_ADDRESS", regexp.MustCompile(`\b127\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`), false},

	// Public IPs — not RFC 1918, not 0.x, not 255.x, not localhost
	{"IP_PUBLIC", regexp.MustCompile(`\b(?:(?:2[0-4]\d|25[0-5]|1\d\d|[1-9]\d|\d)\.){3}(?:2[0-4]\d|25[0-5]|1\d\d|[1-9]\d|\d)\b`), false},

	// Hardcoded domains — quoted strings containing known service domains
	{"HARDCODED_DOMAIN", regexp.MustCompile(`(?i)["'][a-zA-Z0-9\-]+\.(?:accor|booking|expedia|hilton|marriott|hyatt|okta|auth0|firebase|amazonaws|azure|cloudfront|herokuapp|ngrok|googleapis|gstatic|cloudflare|fastly|akamai|stripe|paypal|braintree|twilio|sendgrid|mailgun|algolia|elastic|elasticsearch|mongodb|redis|rabbitmq)[a-zA-Z0-9./\-]*["']`), false},
}

// ─── URL cleaning ────────────────────────────────────────────────────────────

// Trailing characters that are almost never actually part of a URL.
// These accumulate at the end of regex matches from surrounding code.
var trailingJunk = []byte(`"')}]>;,\` + "`")

// cleanURL strips trailing punctuation, unbalanced brackets, and quotes
// that regex overshoots tend to capture.
func cleanURL(s string) string {
	// Strip trailing junk characters
	s = strings.TrimRight(s, string(trailingJunk))

	// Balance parentheses — if more closing than opening, trim from end
	s = balanceParen(s, '(', ')')
	s = balanceParen(s, '[', ']')
	s = balanceParen(s, '{', '}')

	// Strip trailing dots and commas (sentence punctuation bleed)
	s = strings.TrimRight(s, ".,;:!")

	return s
}

// balanceParen removes trailing close-parens that have no matching opener.
func balanceParen(s string, open, close byte) string {
	for len(s) > 0 && s[len(s)-1] == close {
		openCount := strings.Count(s, string(open))
		closeCount := strings.Count(s, string(close))
		if closeCount > openCount {
			s = s[:len(s)-1]
		} else {
			break
		}
	}
	return s
}

// ─── Validation helpers ─────────────────────────────────────────────────────

// isValidURL does a lightweight sanity check — the URL should have a domain-like
// component (at least one dot) to eliminate false positives like "http://abcdefgh".
var domainLike = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9+\-.]*//.+\..+`)

func isValidURL(s string) bool {
	// Must have at least one dot in the authority part
	idx := strings.Index(s, "://")
	if idx < 0 {
		return true // not a scheme URL, skip validation
	}
	rest := s[idx+3:]
	return strings.Contains(rest, ".")
}

// isValidIP checks that each octet is 0-255.
func isValidIP(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if len(p) == 0 || len(p) > 3 {
			return false
		}
		n := 0
		for _, c := range p {
			if c < '0' || c > '9' {
				return false
			}
			n = n*10 + int(c-'0')
		}
		if n > 255 {
			return false
		}
		// no leading zeros (e.g. "01" is not a valid IP octet in most contexts)
		if len(p) > 1 && p[0] == '0' {
			return false
		}
	}
	return true
}

// isValidEmail does basic sanity: must have local@domain.tld with reasonable TLD.
func isValidEmail(s string) bool {
	at := strings.LastIndex(s, "@")
	if at < 1 {
		return false
	}
	domain := s[at+1:]
	// Must have at least one dot
	dot := strings.LastIndex(domain, ".")
	if dot < 1 {
		return false
	}
	tld := domain[dot+1:]
	// TLD should be 2-6 alphabetic chars
	if len(tld) < 2 || len(tld) > 6 {
		return false
	}
	for _, c := range tld {
		if !unicode.IsLetter(c) {
			return false
		}
	}
	return true
}

// isVersionString checks if a string looks like a version number (e.g. "1.2.3.4")
// to avoid matching them as IP addresses.
func isVersionString(s string, fullLine string) bool {
	// If surrounded by version-like context
	idx := strings.Index(fullLine, s)
	if idx < 0 {
		return false
	}
	// Check if preceded by 'v', 'version', '=' or '-' closely
	start := idx - 1
	if start >= 0 {
		c := fullLine[start]
		if c == 'v' || c == 'V' || c == '=' || c == '-' || c == '_' {
			return true
		}
	}
	// Check if there's more dot-separated numbers (like 1.2.3.4.5)
	if idx+len(s) < len(fullLine) && fullLine[idx+len(s)] == '.' {
		return true
	}
	return false
}

// Extensions to scan as text
var scannableExts = map[string]bool{
	".smali": true, ".xml": true, ".json": true,
	".yaml": true, ".yml": true, ".properties": true,
	".txt": true, ".js": true, ".html": true, ".gradle": true,
	".cfg": true, ".ini": true, ".conf": true,
	".kt": true, ".java": true, ".csv": true,
	".sql": true, ".sh": true, ".bat": true,
	".md": true, ".toml": true, ".plist": true,
	".xhtml": true, ".css": true, ".jsx": true,
	".ts": true, ".tsx": true, ".svg": true,
	".map": true, ".env": true, ".pro": true,
}

// ─── Finding ─────────────────────────────────────────────────────────────────

type Finding struct {
	Label       string
	Value       string
	File        string
	Line        int
	HTTPMethod  string   // GET, POST, PUT, DELETE, PATCH, HEAD, OPTIONS
	ContentType string   // application/json, multipart/form-data, etc.
	QueryParams []string // extracted query parameter names from URL
	BodyParams  []string // body/form parameter names found nearby
	Headers     []string // header names found nearby
	Context     []string // surrounding code lines (±3 lines)
}

// ─── Context extraction regexes ──────────────────────────────────────────────

var (
	// HTTP methods — matches method names in various code patterns
	reHTTPMethod = regexp.MustCompile(`(?i)\b(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\b`)

	// Smali HTTP method — const-string or invoke with method name
	reSmaliMethod = regexp.MustCompile(`(?i)"(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)"`)

	// Content-Type values
	reContentType = regexp.MustCompile(`(?i)(?:content[-_]?type|Content-Type)["'\s:=]+["']?([a-zA-Z]+/[a-zA-Z0-9+\-.]+)`)

	// Body/form parameter names — key in key=value, JSON key, or form field
	reBodyParam = regexp.MustCompile(`(?i)(?:"([a-zA-Z_][a-zA-Z0-9_]{1,30})"\s*[:,]|addFormDataPart\("([^"]+)"|put(?:String|Int|Boolean|Double|Long|Float)\("([^"]+)"|param\("([^"]+)"|addQueryParameter\("([^"]+)"|field\("([^"]+)"|query\("([^"]+)"|addHeader\("([^"]+)"|header\("([^"]+)")`)

	// HTTP headers — common header names in code
	reHeaders = regexp.MustCompile(`(?i)(?:addHeader|setHeader|header|setRequestProperty|put)\s*\(\s*"([A-Z][a-zA-Z\-]+)"\s*,`)

	// Retrofit/OkHttp annotations for HTTP methods
	reRetrofitMethod = regexp.MustCompile(`(?i)@(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|HTTP)\s*\(`)

	// Smali method invocations that imply HTTP methods
	reSmaliHTTPInvoke = regexp.MustCompile(`(?i)invoke-(?:virtual|static|interface).*(?:get|post|put|delete|patch)(?:Request|Method|Url|Data|Body|Form)`)

	// Request body patterns
	reRequestBody = regexp.MustCompile(`(?i)(?:RequestBody|MultipartBody|FormBody|JSONObject|JsonObject|HashMap|FormData|URLSearchParams)`)

	// Parameter assignment in JSON-like context
	reJSONKey = regexp.MustCompile(`"([a-zA-Z_][a-zA-Z0-9_]{1,40})"\s*:`)
)

// ─── Noise filter ────────────────────────────────────────────────────────────

// Prefixes to skip — XML namespaces, standards bodies, boilerplate
var noisePrefixes = []string{
	"http://www.w3.org/",
	"http://schemas.android.com/",
	"http://schemas.google.com/",
	"http://ns.adobe.com/",
	"http://www.xml.org/",
	"http://xmlpull.org/",
	"http://schemas.xmlsoap.org/",
	"http://www.apache.org/",
	"http://java.sun.com/",
	"http://javax.xml.org/",
	"http://xmlns.jcp.org/",
	"http://purl.org/",
	"http://www.ietf.org/",
	"http://www.unicode.org/",
	"http://www.w3schools.com/",
	"https://www.w3.org/",
	"https://schemas.android.com/",
	"https://xmlpull.org/",
	"https://www.apache.org/",
	"http://docs.oasis-open.org/",
	"http://relaxng.org/",
}

// Exact values to skip (commonly seen in Android decompiled code)
var noiseExact = map[string]bool{
	"http://localhost":    true,
	"https://localhost":   true,
	"http://example.com":  true,
	"https://example.com": true,
	"http://example.org":  true,
	"https://example.org": true,
	"http://127.0.0.1":    true,
	"https://127.0.0.1":   true,
}

// Substrings anywhere in the value to skip
var noiseContains = []string{
	"schemas.android.com",
	"schemas.xmlsoap.org",
	"xmlpull.org",
	"www.w3.org",
}

// Package/path prefixes that are just standard library references (smali noise)
var noisePackages = []string{
	"Ljava/",
	"Ljavax/",
	"Landroid/",
	"Landroidx/",
	"Ldalvik/",
	"Lkotlin/",
	"Lkotlinx/",
	"Lcom/google/android/gms/internal/",
	"Lcom/google/protobuf/",
}

func isNoise(label, value string) bool {
	lower := strings.ToLower(value)

	// Check exact matches
	if noiseExact[lower] {
		return true
	}

	// Check prefix matches
	for _, prefix := range noisePrefixes {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}

	// Check contains matches
	for _, sub := range noiseContains {
		if strings.Contains(lower, sub) {
			return true
		}
	}

	// Filter noisy smali package names (standard library)
	if label == "PACKAGE_NAME" {
		for _, prefix := range noisePackages {
			if strings.HasPrefix(value, prefix) {
				return true
			}
		}
	}

	// Filter very short URLs that are likely false positives
	if (label == "HTTPS_URL" || label == "HTTP_URL") && len(value) < 15 {
		return true
	}

	return false
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

func logInfo(format string, args ...interface{}) {
	fmt.Fprintf(os.Stderr, colCyan+"[*]"+colReset+" "+format+"\n", args...)
}

func logWarn(format string, args ...interface{}) {
	fmt.Fprintf(os.Stderr, colYellow+"[!]"+colReset+" "+format+"\n", args...)
}

func logErr(format string, args ...interface{}) {
	fmt.Fprintf(os.Stderr, colRed+"[✗]"+colReset+" "+format+"\n", args...)
}

func logOK(format string, args ...interface{}) {
	fmt.Fprintf(os.Stderr, colGreen+"[✓]"+colReset+" "+format+"\n", args...)
}

func checkToolExists(name string) error {
	_, err := exec.LookPath(name)
	if err != nil {
		return fmt.Errorf("%s is not installed or not in PATH — install it first: https://apktool.org/", name)
	}
	return nil
}

// ─── Main ────────────────────────────────────────────────────────────────────

func main() {
	startTime := time.Now()

	// ── Validate arguments ───────────────────────────────────────────────
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, colBold+"Usage:"+colReset+" apk_recon <path-to-apk>\n")
		fmt.Fprintf(os.Stderr, "\n  Extracts and categorises all URLs, endpoints, secrets,\n  and interesting strings from an Android APK.\n\n")
		os.Exit(exitBadArgs)
	}

	apkPath := os.Args[1]

	// Validate file exists
	info, err := os.Stat(apkPath)
	if err != nil {
		if os.IsNotExist(err) {
			logErr("APK file not found: %s", apkPath)
		} else {
			logErr("Cannot access APK file: %v", err)
		}
		os.Exit(exitBadArgs)
	}
	if info.IsDir() {
		logErr("Path is a directory, not a file: %s", apkPath)
		os.Exit(exitBadArgs)
	}

	// Validate extension
	ext := strings.ToLower(filepath.Ext(apkPath))
	if ext != ".apk" {
		logWarn("File does not have .apk extension (got %q) — proceeding anyway", ext)
	}

	// Check apktool is available
	if err := checkToolExists("apktool"); err != nil {
		logErr("%v", err)
		os.Exit(exitApktoolFail)
	}

	// ── Step 1: Decompile with apktool ───────────────────────────────────
	outDir := strings.TrimSuffix(apkPath, filepath.Ext(apkPath)) + "_decompiled"
	logInfo("Decompiling %s → %s", filepath.Base(apkPath), outDir)

	cmd := exec.Command("apktool", "d", apkPath, "-o", outDir, "-f")
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		logErr("apktool decompilation failed: %v", err)
		logErr("Make sure the APK file is valid and apktool is up to date")
		os.Exit(exitApktoolFail)
	}
	logOK("Decompilation complete")

	// ── Step 2: Collect findings ─────────────────────────────────────────
	var (
		mu         sync.Mutex
		seen       = map[string]bool{}
		findings   []Finding
		fileCount  int
		errorCount int
	)

	addFinding := func(f Finding) {
		f.Value = strings.TrimSpace(f.Value)
		if f.Value == "" {
			return
		}
		if isNoise(f.Label, f.Value) {
			return
		}

		// Normalize: lowercase dedup key so http://FOO and http://foo dedup
		key := f.Label + ":" + strings.ToLower(f.Value)
		mu.Lock()
		defer mu.Unlock()
		if seen[key] {
			return
		}
		seen[key] = true

		// Parse query parameters from URL if applicable
		if f.QueryParams == nil {
			f.QueryParams = extractQueryParams(f.Value)
		}

		findings = append(findings, f)
	}

	// ── Step 2a: Scan decompiled text files (concurrent) ─────────────────
	logInfo("Scanning decompiled files...")

	filePaths := make(chan string, 256)
	numWorkers := runtime.NumCPU()
	if numWorkers < 2 {
		numWorkers = 2
	}

	var wg sync.WaitGroup

	// Worker pool
	for i := 0; i < numWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for path := range filePaths {
				relPath, _ := filepath.Rel(outDir, path)
				results, err := scanFile(path, relPath)
				if err != nil {
					mu.Lock()
					errorCount++
					mu.Unlock()
					logWarn("Error scanning %s: %v", relPath, err)
					continue
				}
				for _, f := range results {
					addFinding(f)
				}
			}
		}()
	}

	// Walk the directory tree and feed files to workers
	walkErr := filepath.Walk(outDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			logWarn("Cannot access %s: %v", path, err)
			return nil
		}
		if info.IsDir() {
			return nil
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil
		}

		ext := strings.ToLower(filepath.Ext(path))
		if scannableExts[ext] {
			mu.Lock()
			fileCount++
			mu.Unlock()
			filePaths <- path
		}
		return nil
	})
	close(filePaths)
	wg.Wait()

	if walkErr != nil {
		logWarn("Directory walk encountered errors: %v", walkErr)
	}

	logOK("Scanned %d text files (%d scan errors)", fileCount, errorCount)

	// ── Step 2b: Scan raw APK as ZIP for binary content ──────────────────
	logInfo("Scanning raw APK (ZIP) for embedded strings...")
	zipFindings, zipErr := scanAPKZip(apkPath)
	if zipErr != nil {
		logWarn("ZIP scan error: %v", zipErr)
	} else {
		for _, f := range zipFindings {
			addFinding(f)
		}
		logOK("ZIP scan found %d raw string matches", len(zipFindings))
	}

	// ── Step 2c: Run `strings` on DEX files ──────────────────────────────
	logInfo("Extracting strings from DEX files...")
	dexFindings, dexErr := scanDEXFiles(outDir)
	if dexErr != nil {
		logWarn("DEX scan error: %v", dexErr)
	} else {
		for _, f := range dexFindings {
			addFinding(f)
		}
		logOK("DEX scan found %d string matches", len(dexFindings))
	}

	// ── Step 3: Sort findings by category order, then value ──────────────
	orderIndex := map[string]int{}
	for i, cat := range categoryOrder {
		orderIndex[cat] = i
	}

	sort.Slice(findings, func(i, j int) bool {
		oi, oj := orderIndex[findings[i].Label], orderIndex[findings[j].Label]
		if oi != oj {
			return oi < oj
		}
		return findings[i].Value < findings[j].Value
	})

	// ── Step 4: Count per category ───────────────────────────────────────
	catCounts := map[string]int{}
	for _, f := range findings {
		catCounts[f.Label]++
	}

	// ── Step 5: Write output.txt ─────────────────────────────────────────
	elapsed := time.Since(startTime)
	outFileName := "output.txt"

	outFile, err := os.Create(outFileName)
	if err != nil {
		logErr("Cannot create %s: %v", outFileName, err)
		os.Exit(exitScanFail)
	}
	defer outFile.Close()

	w := bufio.NewWriter(outFile)

	// Header
	fmt.Fprintf(w, "╔══════════════════════════════════════════════════════════════════════════════╗\n")
	fmt.Fprintf(w, "║                           APK RECON REPORT                                  ║\n")
	fmt.Fprintf(w, "╠══════════════════════════════════════════════════════════════════════════════╣\n")
	fmt.Fprintf(w, "║  Generated : %-63s║\n", time.Now().Format("2006-01-02 15:04:05"))
	fmt.Fprintf(w, "║  APK       : %-63s║\n", truncStr(filepath.Base(apkPath), 63))
	fmt.Fprintf(w, "║  Duration  : %-63s║\n", elapsed.Round(time.Millisecond).String())
	fmt.Fprintf(w, "║  Files     : %-63s║\n", fmt.Sprintf("%d scanned", fileCount))
	fmt.Fprintf(w, "║  Findings  : %-63s║\n", fmt.Sprintf("%d unique", len(findings)))
	fmt.Fprintf(w, "╚══════════════════════════════════════════════════════════════════════════════╝\n\n")

	// Category summary table
	fmt.Fprintf(w, "┌─────────────────────────┬───────┐\n")
	fmt.Fprintf(w, "│ Category                │ Count │\n")
	fmt.Fprintf(w, "├─────────────────────────┼───────┤\n")
	for _, cat := range categoryOrder {
		count := catCounts[cat]
		if count > 0 {
			fmt.Fprintf(w, "│ %-23s │ %5d │\n", cat, count)
		}
	}
	fmt.Fprintf(w, "├─────────────────────────┼───────┤\n")
	fmt.Fprintf(w, "│ TOTAL                   │ %5d │\n", len(findings))
	fmt.Fprintf(w, "└─────────────────────────┴───────┘\n\n")

	// Findings by category
	currentLabel := ""
	for _, f := range findings {
		if f.Label != currentLabel {
			currentLabel = f.Label
			cat := categories[currentLabel]
			tag := ""
			if cat.Tag != "" {
				tag = "  [" + cat.Tag + "]"
			}
			fmt.Fprintf(w, "\n━━ %s %s (%d)%s ━━\n\n", cat.Icon, currentLabel, catCounts[currentLabel], tag)
		}
		fmt.Fprintf(w, "  [%s:%d]\n  %s\n", f.File, f.Line, f.Value)

		// Print extracted metadata
		hasMetadata := false
		if f.HTTPMethod != "" {
			fmt.Fprintf(w, "    ├─ Method       : %s\n", f.HTTPMethod)
			hasMetadata = true
		}
		if f.ContentType != "" {
			fmt.Fprintf(w, "    ├─ Content-Type : %s\n", f.ContentType)
			hasMetadata = true
		}
		if len(f.QueryParams) > 0 {
			fmt.Fprintf(w, "    ├─ Query Params : %s\n", strings.Join(f.QueryParams, ", "))
			hasMetadata = true
		}
		if len(f.BodyParams) > 0 {
			fmt.Fprintf(w, "    ├─ Body Params  : %s\n", strings.Join(f.BodyParams, ", "))
			hasMetadata = true
		}
		if len(f.Headers) > 0 {
			fmt.Fprintf(w, "    ├─ Headers      : %s\n", strings.Join(f.Headers, ", "))
			hasMetadata = true
		}
		if len(f.Context) > 0 {
			fmt.Fprintf(w, "    └─ Context:\n")
			for _, cl := range f.Context {
				fmt.Fprintf(w, "       │ %s\n", cl)
			}
			hasMetadata = true
		}
		if !hasMetadata {
			fmt.Fprintln(w)
		}
		fmt.Fprintln(w)
	}

	if err := w.Flush(); err != nil {
		logErr("Error writing to %s: %v", outFileName, err)
		os.Exit(exitScanFail)
	}

	// ── Step 6: Print terminal summary ───────────────────────────────────
	fmt.Fprintf(os.Stderr, "\n%s%s══════════════════════════════════════════════════════════════%s\n", colBold, colCyan, colReset)
	fmt.Fprintf(os.Stderr, "%s  APK RECON COMPLETE%s\n", colBold, colReset)
	fmt.Fprintf(os.Stderr, "%s%s══════════════════════════════════════════════════════════════%s\n\n", colBold, colCyan, colReset)

	for _, cat := range categoryOrder {
		count := catCounts[cat]
		if count > 0 {
			c := categories[cat]
			tag := ""
			if c.Tag != "" {
				tag = c.Colour + " [" + c.Tag + "]" + colReset
			}
			fmt.Fprintf(os.Stderr, "  %s %-20s %s%4d%s%s\n", c.Icon, c.Name, colBold, count, colReset, tag)
		}
	}

	fmt.Fprintf(os.Stderr, "\n  %s────────────────────────────────────%s\n", colDim, colReset)
	fmt.Fprintf(os.Stderr, "  %sTOTAL%s                          %s%4d%s\n", colBold, colReset, colBold, len(findings), colReset)
	fmt.Fprintf(os.Stderr, "  %sDuration%s                       %s\n", colDim, colReset, elapsed.Round(time.Millisecond))
	fmt.Fprintf(os.Stderr, "  %sReport%s                         %s\n\n", colDim, colReset, outFileName)

	if len(findings) == 0 {
		logWarn("No findings — the APK may be obfuscated or contain no interesting strings")
	} else {
		logOK("Done! %d findings written to %s", len(findings), outFileName)
	}
}

// ─── processMatch applies post-processing and validation to a raw regex match ─

func processMatch(p Pattern, rawMatch, fullLine string) (string, bool) {
	value := strings.TrimSpace(rawMatch)

	// Post-clean: strip trailing junk from URL-like matches
	if p.PostClean {
		value = cleanURL(value)
	}

	if value == "" {
		return "", false
	}

	// Validate URLs have a real domain
	switch p.Label {
	case "HTTPS_URL", "HTTP_URL", "WEBSOCKET", "FTP",
		"S3_BUCKET", "FIREBASE_URL", "CLOUD_URL", "CDN_URL",
		"TRACKING_URL", "DEEP_LINK":
		if !isValidURL(value) {
			return "", false
		}
	}

	// For DEEP_LINK: filter out schemes already handled by specific patterns
	if p.Label == "DEEP_LINK" {
		idx := strings.Index(value, "://")
		if idx > 0 {
			scheme := strings.ToLower(value[:idx])
			excluded := map[string]bool{
				"http": true, "https": true, "ftp": true, "ftps": true,
				"ws": true, "wss": true, "file": true, "data": true,
				"content": true, "jar": true, "mailto": true,
				"javascript": true, "about": true, "blob": true,
				"s3": true, "gs": true, "jdbc": true,
				"mongodb": true, "mongodb+srv": true,
				"postgres": true, "postgresql": true,
				"mysql": true, "mariadb": true,
				"redis": true, "rediss": true,
				"amqp": true, "amqps": true, "mssql": true,
			}
			if excluded[scheme] {
				return "", false
			}
		}
	}

	// Validate IPs
	if p.Label == "IP_ADDRESS" || p.Label == "IP_PUBLIC" {
		if !isValidIP(value) {
			return "", false
		}
		if isVersionString(value, fullLine) {
			return "", false
		}
	}

	// Exclude private IPs from IP_PUBLIC
	if p.Label == "IP_PUBLIC" {
		if strings.HasPrefix(value, "10.") ||
			strings.HasPrefix(value, "192.168.") ||
			strings.HasPrefix(value, "127.") ||
			strings.HasPrefix(value, "0.") ||
			strings.HasPrefix(value, "255.") {
			return "", false
		}
		// Check 172.16-31.x.x
		if strings.HasPrefix(value, "172.") {
			parts := strings.SplitN(value, ".", 3)
			if len(parts) >= 2 {
				n := 0
				for _, c := range parts[1] {
					n = n*10 + int(c-'0')
				}
				if n >= 16 && n <= 31 {
					return "", false
				}
			}
		}
	}

	// Validate emails
	if p.Label == "EMAIL" {
		if !isValidEmail(value) {
			return "", false
		}
	}

	return value, true
}

// ─── scanFile scans a single text file for all patterns ──────────────────────
// It buffers all lines so it can extract context (±3 lines) around each match.

const contextRadius = 3 // lines above and below to capture

func scanFile(path, relPath string) ([]Finding, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open: %w", err)
	}
	defer file.Close()

	// Buffer all lines for context extraction
	var lines []string
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 1024*1024), 1024*1024)
	for scanner.Scan() {
		lines = append(lines, scanner.Text())
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan: %w", err)
	}

	var findings []Finding

	for lineIdx, line := range lines {
		for _, p := range patterns {
			matches := p.Regex.FindAllString(line, -1)
			for _, raw := range matches {
				value, ok := processMatch(p, raw, line)
				if !ok {
					continue
				}

				// Build context window (±contextRadius lines)
				start := lineIdx - contextRadius
				if start < 0 {
					start = 0
				}
				end := lineIdx + contextRadius + 1
				if end > len(lines) {
					end = len(lines)
				}
				contextLines := lines[start:end]

				// Extract metadata from context
				f := Finding{
					Label: p.Label,
					Value: value,
					File:  relPath,
					Line:  lineIdx + 1,
				}

				// Only extract HTTP context for URL-like findings
				if isURLCategory(p.Label) {
					extractHTTPContext(&f, contextLines, line)
				}

				findings = append(findings, f)
			}
		}
	}

	return findings, nil
}

// isURLCategory returns true for labels that represent URLs/endpoints.
func isURLCategory(label string) bool {
	switch label {
	case "HTTPS_URL", "HTTP_URL", "WEBSOCKET", "FTP",
		"DEEP_LINK", "API_ENDPOINT", "GRAPHQL",
		"S3_BUCKET", "FIREBASE_URL", "CLOUD_URL", "CDN_URL",
		"TRACKING_URL", "REDIRECT_URI", "BASE_URL",
		"DB_CONNECTION", "OAUTH_ENDPOINT":
		return true
	}
	return false
}

// extractHTTPContext analyses the context lines around a URL match and populates
// the Finding with HTTP method, content type, parameters, headers, and context snippet.
func extractHTTPContext(f *Finding, contextLines []string, matchLine string) {
	// Join all context into a single block for scanning
	block := strings.Join(contextLines, "\n")

	// ── HTTP Method ─────────────────────────────────────────────────────
	// Check Retrofit annotations first (most reliable)
	if m := reRetrofitMethod.FindStringSubmatch(block); len(m) > 1 {
		f.HTTPMethod = strings.ToUpper(m[1])
	} else if m := reSmaliMethod.FindStringSubmatch(block); len(m) > 1 {
		f.HTTPMethod = strings.ToUpper(m[1])
	} else if m := reSmaliHTTPInvoke.FindStringSubmatch(block); len(m) > 0 {
		// Try to extract method from invoke name
		lower := strings.ToLower(m[0])
		for _, method := range []string{"post", "put", "delete", "patch", "get"} {
			if strings.Contains(lower, method) {
				f.HTTPMethod = strings.ToUpper(method)
				break
			}
		}
	} else if m := reHTTPMethod.FindStringSubmatch(block); len(m) > 1 {
		// Generic method name — only if it looks intentional (not a random word)
		method := strings.ToUpper(m[1])
		if method != "OPTIONS" && method != "HEAD" { // these are less commonly hardcoded
			f.HTTPMethod = method
		}
	}

	// ── Content-Type ────────────────────────────────────────────────────
	if m := reContentType.FindStringSubmatch(block); len(m) > 1 {
		f.ContentType = m[1]
	} else {
		// Infer from body builder patterns
		if reRequestBody.MatchString(block) {
			if strings.Contains(block, "JSONObject") || strings.Contains(block, "JsonObject") || strings.Contains(block, "application/json") {
				f.ContentType = "application/json"
			} else if strings.Contains(block, "MultipartBody") || strings.Contains(block, "multipart") {
				f.ContentType = "multipart/form-data"
			} else if strings.Contains(block, "FormBody") || strings.Contains(block, "FormData") || strings.Contains(block, "URLSearchParams") {
				f.ContentType = "application/x-www-form-urlencoded"
			}
		}
	}

	// ── Body/Form Parameters ────────────────────────────────────────────
	bodyParamSet := map[string]bool{}
	for _, m := range reBodyParam.FindAllStringSubmatch(block, -1) {
		for _, g := range m[1:] {
			if g != "" && !isGenericParamName(g) {
				bodyParamSet[g] = true
			}
		}
	}
	// Also extract JSON keys from the context
	for _, m := range reJSONKey.FindAllStringSubmatch(block, -1) {
		if m[1] != "" && !isGenericParamName(m[1]) {
			bodyParamSet[m[1]] = true
		}
	}
	for p := range bodyParamSet {
		f.BodyParams = append(f.BodyParams, p)
	}
	sort.Strings(f.BodyParams)

	// ── Headers ─────────────────────────────────────────────────────────
	headerSet := map[string]bool{}
	for _, m := range reHeaders.FindAllStringSubmatch(block, -1) {
		if m[1] != "" {
			headerSet[m[1]] = true
		}
	}
	for h := range headerSet {
		f.Headers = append(f.Headers, h)
	}
	sort.Strings(f.Headers)

	// ── Trim context to only interesting lines ───────────────────────────
	var trimmedCtx []string
	for _, cl := range contextLines {
		trimmed := strings.TrimSpace(cl)
		if trimmed != "" && trimmed != matchLine && len(trimmed) > 3 {
			if len(trimmed) > 120 {
				trimmed = trimmed[:117] + "..."
			}
			trimmedCtx = append(trimmedCtx, trimmed)
		}
	}
	if len(trimmedCtx) > 6 {
		trimmedCtx = trimmedCtx[:6] // cap at 6 context lines
	}
	f.Context = trimmedCtx
}

// isGenericParamName returns true for parameter names that are too generic to be useful.
func isGenericParamName(name string) bool {
	generic := map[string]bool{
		"key": true, "value": true, "type": true, "name": true,
		"id": true, "data": true, "result": true, "error": true,
		"this": true, "self": true, "null": true, "true": true,
		"false": true, "string": true, "int": true, "bool": true,
		"class": true, "object": true, "array": true, "list": true,
		"map": true, "set": true, "const": true, "var": true,
		"let": true, "new": true, "return": true, "void": true,
		"static": true, "final": true, "public": true, "private": true,
	}
	return generic[strings.ToLower(name)]
}

// extractQueryParams parses a URL string and returns its query parameter names.
func extractQueryParams(rawURL string) []string {
	// Find the query string portion
	idx := strings.Index(rawURL, "?")
	if idx < 0 {
		return nil
	}
	query := rawURL[idx+1:]
	// Strip fragment
	if fi := strings.Index(query, "#"); fi >= 0 {
		query = query[:fi]
	}

	parsed, err := url.ParseQuery(query)
	if err != nil {
		return nil
	}

	var params []string
	for k, v := range parsed {
		if k == "" {
			continue
		}
		entry := k
		if len(v) > 0 && v[0] != "" {
			example := v[0]
			if len(example) > 30 {
				example = example[:27] + "..."
			}
			entry += "=" + example
		}
		params = append(params, entry)
	}
	sort.Strings(params)
	return params
}

// ─── scanAPKZip reads the APK as a ZIP and extracts strings from binary entries

func scanAPKZip(apkPath string) ([]Finding, error) {
	r, err := zip.OpenReader(apkPath)
	if err != nil {
		return nil, fmt.Errorf("open zip: %w", err)
	}
	defer r.Close()

	var findings []Finding

	interestingNames := []string{"classes.dex", "resources.arsc"}
	interestingSuffix := []string{".dex", ".arsc", ".so"}

	for _, f := range r.File {
		name := strings.ToLower(f.Name)
		interesting := false

		for _, n := range interestingNames {
			if strings.Contains(name, n) {
				interesting = true
				break
			}
		}
		if !interesting {
			for _, s := range interestingSuffix {
				if strings.HasSuffix(name, s) {
					interesting = true
					break
				}
			}
		}
		if !interesting {
			continue
		}

		rc, err := f.Open()
		if err != nil {
			logWarn("Cannot open ZIP entry %s: %v", f.Name, err)
			continue
		}

		data, err := io.ReadAll(io.LimitReader(rc, 100*1024*1024))
		rc.Close()
		if err != nil {
			logWarn("Error reading ZIP entry %s: %v", f.Name, err)
			continue
		}

		extracted := extractStrings(data, 8)
		for lineIdx, s := range extracted {
			for _, p := range patterns {
				matches := p.Regex.FindAllString(s, -1)
				for _, raw := range matches {
					if value, ok := processMatch(p, raw, s); ok {
						findings = append(findings, Finding{
							Label: p.Label,
							Value: value,
							File:  "APK:" + f.Name,
							Line:  lineIdx + 1,
						})
					}
				}
			}
		}
	}

	return findings, nil
}

// ─── scanDEXFiles runs the `strings` utility on .dex files if available ──────

func scanDEXFiles(outDir string) ([]Finding, error) {
	if _, err := exec.LookPath("strings"); err != nil {
		return nil, fmt.Errorf("`strings` utility not found in PATH (install binutils)")
	}

	var dexFiles []string
	err := filepath.Walk(outDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if !info.IsDir() && strings.HasSuffix(strings.ToLower(info.Name()), ".dex") {
			dexFiles = append(dexFiles, path)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk for DEX: %w", err)
	}

	var findings []Finding

	for _, dexPath := range dexFiles {
		relPath, _ := filepath.Rel(outDir, dexPath)
		cmd := exec.Command("strings", "-n", "8", dexPath)
		output, err := cmd.Output()
		if err != nil {
			logWarn("strings command failed on %s: %v", relPath, err)
			continue
		}

		scanner := bufio.NewScanner(bytes.NewReader(output))
		lineNum := 0
		for scanner.Scan() {
			lineNum++
			line := scanner.Text()
			for _, p := range patterns {
				matches := p.Regex.FindAllString(line, -1)
				for _, raw := range matches {
					if value, ok := processMatch(p, raw, line); ok {
						findings = append(findings, Finding{
							Label: p.Label,
							Value: value,
							File:  "DEX:" + relPath,
							Line:  lineNum,
						})
					}
				}
			}
		}
	}

	return findings, nil
}

// ─── extractStrings extracts printable ASCII strings of at least minLen from binary data

func extractStrings(data []byte, minLen int) []string {
	var result []string
	var current []byte

	for i := 0; i < len(data); {
		r, size := utf8.DecodeRune(data[i:])
		if r >= 32 && r < 127 {
			current = append(current, data[i:i+size]...)
		} else {
			if len(current) >= minLen {
				result = append(result, string(current))
			}
			current = current[:0]
		}
		i += size
	}
	if len(current) >= minLen {
		result = append(result, string(current))
	}
	return result
}

// ─── truncStr truncates a string to max length with ellipsis ─────────────────

func truncStr(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen-3] + "..."
}
