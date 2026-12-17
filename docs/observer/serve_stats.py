#!/usr/bin/env python3
"""种子机只读 stats 服务:只对外提供 stats.json 一个文件,带 CORS。
配合 export_stats.py 定时导出(建议每 30 秒),观察页(GitHub Pages)
fetch 本服务即可实时,不暴露节点 RPC、不托管资金。

用法: python3 serve_stats.py [port] [stats_path]
默认 port=31417, stats_path=stats.json。只响应 GET /stats.json,其余 404。
上线前需在 GCP 防火墙放行该端口(需用户点头)。
"""
import http.server
import os
import sys

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 31417
STATS = sys.argv[2] if len(sys.argv) > 2 else "stats.json"


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        route=self.path.split("?")[0]
        if route in ("/","/index.html") and os.path.exists("index.html"):
            body=open("index.html","rb").read()
            self.send_response(200); self.send_header("Content-Type","text/html; charset=utf-8")
            self.send_header("Content-Length",str(len(body))); self.end_headers(); self.wfile.write(body); return
        if route != "/stats.json" or not os.path.exists(STATS):
            self.send_response(404)
            self.end_headers()
            return
        with open(STATS, "rb") as f:
            body = f.read()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    http.server.ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
