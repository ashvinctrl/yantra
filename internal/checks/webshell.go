package checks

import (
	"io/fs"
	"path"
	"regexp"
	"strings"

	"github.com/ashvinctrl/yantra/internal/heur"
	"github.com/ashvinctrl/yantra/internal/model"
)

var webRoots = []string{"/var/www", "/srv/www", "/srv/http", "/usr/share/nginx/html", "/usr/local/apache2/htdocs",
	"/var/lib/tomcat*/webapps", "/opt/tomcat*/webapps", "/opt/lampp/htdocs", "/usr/share/httpd", "/home/*/public_html"}

var webExt = map[string]bool{".php": true, ".phtml": true, ".php3": true, ".php4": true, ".php5": true, ".php7": true, ".phar": true,
	".pht": true, ".inc": true, ".jsp": true, ".jspx": true, ".asp": true, ".aspx": true, ".cgi": true, ".pl": true,
	".py": true, ".sh": true, ".rb": true}

type webRule struct {
	re  *regexp.Regexp
	sev model.Severity
	why string
}

const req = `\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES)\b|\$HTTP_\w+_VARS|getallheaders\(\)|php://input`

var webRules = []webRule{
	{regexp.MustCompile(`(?i)\b(eval|assert|system|shell_exec|passthru|exec|popen|proc_open|pcntl_exec|create_function)\s*\(\s*(@\s*)?(stripslashes\s*\(\s*)?(` + req + `)`), model.High,
		"runs code or a command taken straight from the HTTP request"},
	{regexp.MustCompile("`\\s*\\$_(GET|POST|REQUEST|COOKIE)"), model.High, "runs a shell command taken from the HTTP request (backticks)"},
	{regexp.MustCompile(`(?i)\b(eval|assert)\s*\(\s*(@\s*)?(base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|strrev|hex2bin|convert_uudecode)\s*\(`), model.High,
		"evaluates a decoded payload"},
	{regexp.MustCompile(`(?i)\bpreg_replace\s*\(\s*['"][/#~|].*[/#~|][a-df-z]*e[a-z]*['"]\s*,`), model.Medium, "preg_replace with the /e modifier evaluates code"},
	{regexp.MustCompile(`(?i)\$\w+\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)\[`), model.High, "calls a function whose name or argument comes from the request"},
	{regexp.MustCompile(`(?i)\b(move_uploaded_file)\s*\(.*\$_FILES.*\$_(GET|POST|REQUEST)`), model.Medium, "writes an uploaded file to a path chosen by the request"},
	{regexp.MustCompile(`Runtime\.getRuntime\(\)\.exec\s*\(\s*request\.getParameter`), model.High, "JSP runs a command taken from the request"},
	{regexp.MustCompile(`(?i)ProcessBuilder\s*\([^)]*request\.getParameter`), model.High, "JSP runs a command taken from the request"},
	{regexp.MustCompile(`(?i)Process\.Start\s*\([^)]*Request(\.Form|\.QueryString|\[)`), model.High, "ASP.NET runs a command taken from the request"},
	{regexp.MustCompile(`(?i)\b(fsockopen|stream_socket_client)\s*\([^)]*\)\s*;[^\n]*\b(proc_open|shell_exec|system|exec)\s*\(`), model.Critical, "PHP reverse shell"},
}

var phpTaint = regexp.MustCompile(`\$(\w+)\s*=\s*[^;]*?(` + req + `)`)

func (c *Context) webFinding(p, text string, start, end int) *model.Finding {
	fi := c.File(p)
	if fi.PkgStatus == model.PkgVerified {
		return nil
	}
	if end <= start {
		end = min(len(text), start+200)
	}
	return &model.Finding{Check: "webshell", Technique: "T1505.003", Path: p, Line: 1 + strings.Count(text[:start], "\n"),
		Entry: clip(strings.TrimSpace(text[start:min(end, start+200)]), 200), Title: "web shell pattern in " + path.Base(p), File: fi}
}

// WebShells looks for server-side scripts in web roots that run what the
// request tells them to: the standard way to keep access through a web
// server.
func WebShells(c *Context) []model.Finding {
	var out []model.Finding
	const maxFiles = 200000
	n := 0
	seen := map[string]bool{}
	for _, pat := range webRoots {
		for _, root := range c.globAll(pat) {
			r, err := c.FS.Resolve(root)
			if err != nil || seen[r] {
				continue
			}
			seen[r] = true
			skip := func(p string) bool {
				b := path.Base(p)
				return b == "node_modules" || b == ".git" || strings.Count(strings.TrimPrefix(p, root), "/") > 12
			}
			c.FS.Walk(root, skip, func(p string, de fs.DirEntry) {
				if de.IsDir() || n >= maxFiles || !webExt[strings.ToLower(path.Ext(p))] {
					return
				}
				n++
				data, _, err := c.FS.ReadFile(p)
				if err != nil {
					return
				}
				text := string(data)
				var f *model.Finding
				for _, ru := range webRules {
					if loc := ru.re.FindStringIndex(text); loc != nil {
						if f == nil {
							fi := c.File(p)
							if fi.PkgStatus == model.PkgVerified {
								return
							}
							f = &model.Finding{Check: "webshell", Technique: "T1505.003", Path: p, Line: 1 + strings.Count(text[:loc[0]], "\n"),
								Entry: clip(strings.TrimSpace(text[loc[0]:min(loc[1], loc[0]+200)]), 200), Title: "web shell pattern in " + path.Base(p), File: fi}
						}
						f.Raise(ru.sev, ru.why)
					}
				}
				// The request value often goes through a variable first:
				// $c = $_REQUEST['c']; system($c);
				for _, m := range phpTaint.FindAllStringSubmatchIndex(text, -1) {
					v := text[m[2]:m[3]]
					sink := regexp.MustCompile(`(?i)\b(eval|assert|system|shell_exec|passthru|exec|popen|proc_open|pcntl_exec)\s*\(\s*\$` + regexp.QuoteMeta(v) + `\b`)
					if loc := sink.FindStringIndex(text[m[1]:]); loc != nil {
						if f == nil {
							f = c.webFinding(p, text, m[0], m[1]+loc[1])
							if f == nil {
								return
							}
						}
						f.Raise(model.High, "runs code or a command taken from the HTTP request (through $"+v+")")
						break
					}
				}
				for _, h := range heur.Text(text) {
					if h.Severity >= model.High {
						if f == nil {
							f = c.webFinding(p, text, 0, 0)
							if f == nil {
								return
							}
						}
						f.Raise(h.Severity, h.Reason)
					}
				}
				if f != nil {
					out = append(out, *f)
				}
			})
		}
	}
	if n >= maxFiles {
		c.Note("webshell: stopped after %d files in web roots", maxFiles)
	}
	return Finish(out)
}
