import http.server,sys,os,functools
CSP="default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; worker-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'; require-trusted-types-for 'script'; trusted-types argus-engine"
class H(http.server.SimpleHTTPRequestHandler):
    extensions_map={**http.server.SimpleHTTPRequestHandler.extensions_map,'.mjs':'text/javascript','.js':'text/javascript','.wasm':'application/wasm','.whl':'application/octet-stream'}
    def end_headers(self):
        for k,v in (('Content-Security-Policy',CSP),('X-Content-Type-Options','nosniff'),('Cross-Origin-Opener-Policy','same-origin'),('Cross-Origin-Resource-Policy','same-origin'),('Cache-Control','max-age=3600')): self.send_header(k,v)
        super().end_headers()
    def log_message(self,*a): pass
http.server.ThreadingHTTPServer(('127.0.0.1',int(sys.argv[2])),functools.partial(H,directory=sys.argv[1])).serve_forever()
