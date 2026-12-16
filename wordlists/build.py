"""Build the ffuf wordlists: SecLists files (pinned commit) plus short hand-written
lists for frameworks SecLists barely covers, one file per tech, filtered.

The built files are committed, so the image build needs no network; re-run this
only to change the lists:  python wordlists/build.py

Filtered out:
- attack payloads (traversal, encoded bytes, query strings, shell characters):
  the fuzz step only asks for paths
- any path segment starting with "." — dotfiles (.git, .env, ...) and .well-known
  have their own checks in the scanner
- heap dumps: a memory dump is the target's secrets, not a bounded read
- paths that trigger an action (jolokia exec, actuator shutdown/restart/...)
- static assets (js, css, images, fonts, source maps) from SecLists: nothing
  to find there, nor in WordPress core files (wp-includes/, wp-admin/, themes)
"""

import re
import urllib.request
from pathlib import Path

SECLISTS = "https://raw.githubusercontent.com/danielmiessler/SecLists/057ec4cb6694a586a219787b97ad04b1507893f0/Discovery/Web-Content/"
OUT = Path(__file__).parent
MAX_LINES = 8000

# tech -> SecLists files under Discovery/Web-Content/. "base" runs on every target.
SOURCES = {
    # common.txt: general directories/files; quickhits: sensitive files; MCP paths.
    "base": ["common.txt", "quickhits.txt", "mcp-server.txt"],
    "graphql": ["graphql.txt"],
    "wordpress": ["CMS/wordpress.fuzz.txt"],
    "php": ["Programming-Language-Specific/PHP.fuzz.txt"],
    "spring": ["Programming-Language-Specific/Java-Spring-Boot.txt"],
    "tomcat": ["Web-Servers/Apache-Tomcat.txt", "Web-Servers/JBoss.txt"],
    "rails": ["Programming-Language-Specific/ror.txt"],
    "nginx": ["Web-Servers/nginx.txt"],
    "aspnet": ["Web-Servers/IIS.txt", "Programming-Language-Specific/ASP.NET/ELMAH-Debugger.txt"],
}

# Known paths for stacks SecLists has no (usable) list for.
HAND = {
    "nextjs": """
        api/auth/session api/auth/providers api/auth/csrf api/auth/signin
        api/health api/healthz api/status api/hello api/graphql api/trpc
        api/revalidate api/preview api/draft api/config api/env api/debug
        api/admin api/me api/user api/users _next/webpack-hmr
        __nextjs_original-stack-frame _next/static/development/_devPagesManifest.json
    """,
    "nuxt": """
        __nuxt_error _nuxt/builds/latest.json _payload.json api/_content/query
        __nuxt_devtools__/client api/health api/auth/session api/hello api/config
    """,
    "sveltekit": """
        _app/version.json _app/env.js __data.json auth/session auth/providers
        auth/csrf api/health
    """,
    "remix": "__manifest healthcheck resources/healthcheck build/",
    "trpc": "trpc api/trpc trpc-panel api/trpc-panel api/panel",
    "laravel": """
        telescope telescope/requests horizon horizon/api/stats _ignition/health-check
        _debugbar/open storage/logs/laravel.log nova sanctum/csrf-cookie api/user
        log-viewer pulse filament admin
    """,
    "wordpress": """
        wp-json/ wp-json/wp/v2/users wp-admin/install.php wp-admin/setup-config.php
        wp-admin/admin-ajax.php wp-admin/ xmlrpc.php wp-login.php
    """,
    "symfony":"_profiler _profiler/latest _profiler/phpinfo _wdt app_dev.php config.php",
    "django": """
        admin/ admin/login/ __debug__/ api/schema/ api/schema/swagger-ui/ api/docs/
        silk/ rosetta/ accounts/login/ api-auth/login/ static/admin/ media/ jet/
        grappelli/ graphql
    """,
    "python": "docs redoc openapi.json api/docs api/openapi.json console admin/ flower metrics",
    "go": """
        debug/pprof/ debug/pprof/cmdline debug/pprof/goroutine debug/vars metrics
        healthz readyz livez version
    """,
    "node": """
        package.json package-lock.json yarn.lock server.js app.js api-docs status
        metrics socket.io/ graphql node_modules/ appmetrics-dash swagger-stats/ui
        admin/queues
    """,
    "apache": """
        server-status server-info balancer-manager jkstatus cgi-bin/ cgi-bin/printenv
        cgi-bin/test-cgi manual/ icons/
    """,
}

BAD = re.compile(r"\.\.|[%?#\s<>'\"\\*{}|;`$!]")
ACTION = re.compile(r"heapdump|exec|shutdown|restart|refresh|pause|resume|delete|kill", re.I)
STATIC = re.compile(r"\.(js|css|map|gif|png|jpe?g|svg|ico|woff2?|ttf|eot)$", re.I)
# WordPress core files: every install has them, so they only add requests.
CORE = re.compile(r"^/?(wp-includes|wp-admin|wp-content/themes)/")


def clean(lines):
    seen = set()
    for line in lines:
        path = line.strip().lstrip("/")
        if not path or path in seen or BAD.search(path):
            continue
        if any(seg.startswith(".") for seg in path.split("/")) or ACTION.search(path):
            continue
        seen.add(path)
        yield path


def main():
    for tech in sorted(SOURCES.keys() | HAND.keys()):
        lines = HAND.get(tech, "").split()  # hand-picked: server.js etc. stay
        for name in SOURCES.get(tech, []):
            with urllib.request.urlopen(SECLISTS + name, timeout=30) as r:
                lines += [l for l in r.read().decode(errors="replace").splitlines()
                          if not STATIC.search(l.strip()) and not CORE.search(l.strip())]
        paths = list(clean(lines))[:MAX_LINES]
        (OUT / f"{tech}.txt").write_text("\n".join(paths) + "\n")
        print(f"{tech}: {len(paths)}")


if __name__ == "__main__":
    main()
