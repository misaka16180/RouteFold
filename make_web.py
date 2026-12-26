"""Build a self-contained offline HTML from the same reviewed GitHub Pages files."""
import base64
import hashlib
import html
from pathlib import Path
import re
import sys
from web_catalog import ROOT, VERSION, data

DOCS=ROOT/"docs"
YAML_HASH="51ab4b7f187cc9b410a061a2e28d5800cac6b43a69d4a5fa8f6ce6f02b2f83a1"


def checksum(content):
    return "'sha256-"+base64.b64encode(hashlib.sha256(content.encode()).digest()).decode()+"'"


def build_html():
    doc=(DOCS/"index.html").read_text("utf8")
    if (DOCS/"catalog.js").read_text("utf8")!=data():raise ValueError("Run python web_catalog.py first.")
    if hashlib.sha256((DOCS/"vendor/js-yaml.min.js").read_bytes()).hexdigest()!=YAML_HASH:
        raise ValueError("Vendored YAML parser differs from reviewed release.")
    css=(DOCS/"style.css").read_text("utf8")
    logo="data:image/svg+xml;base64,"+base64.b64encode((DOCS/"mark.svg").read_bytes()).decode()
    doc=doc.replace('href="mark.svg"','href="'+logo+'"').replace('src="mark.svg"','src="'+logo+'"')
    doc=doc.replace('<link rel="stylesheet" href="style.css">',"<style>"+css+"</style>")
    doc=doc.replace("style-src 'self'","style-src "+checksum(css)).replace("img-src 'self' data:","img-src data:")
    parts=re.findall(r'<script defer src="([^"]+)"></script>',doc)
    if parts!=["vendor/js-yaml.min.js","catalog.js","compiler.js","app.js"]:raise ValueError("Unexpected scripts")
    values=[]
    for f in parts:
        b=(DOCS/f).read_text("utf8")
        b=re.sub(r"(?m)^//# sourceMappingURL=.*$","",b)
        if "</script" in b.lower():raise ValueError("Unexpected script close")
        values.append(b)
        doc=doc.replace('<script defer src="'+f+'"></script>',"")
    doc=doc.replace("script-src 'self'","script-src "+" ".join(map(checksum,values)))
    doc=doc.replace("</body>","".join("<script>"+v+"</script>" for v in values)+"</body>")
    doc=doc.replace("网页需要 JavaScript","离线网页需要 JavaScript").replace("配置台</a>","离线配置</a>")
    doc=doc.replace('<a href="vendor/js-yaml.LICENSE.txt" target="_blank" rel="noopener noreferrer">js-yaml 4.3.3（MIT）</a>',
                    "js-yaml 4.3.3（MIT）")
    notices=(ROOT/"LICENSE").read_text("utf8")+"\n\njs-yaml\n"+(DOCS/"vendor/js-yaml.LICENSE.txt").read_text("utf8")
    doc=doc.replace('</dialog>\n<dialog id="listDialog"', '<details><summary>MIT 开源许可与版权</summary><pre>'+
                    html.escape(notices)+'</pre></details></dialog>\n<dialog id="listDialog"')
    if "Vitaly Puzrin" not in doc:raise ValueError("Missing license")
    return doc


if __name__=="__main__":
    path=(Path(sys.argv[1]) if len(sys.argv)>1 else ROOT/"build").resolve()
    path.mkdir(exist_ok=True,parents=True)
    dst=path/("RouteFold-"+VERSION+"-offline.html")
    dst.write_text(build_html(),encoding="utf8",newline="\n")
    print(dst.name,dst.stat().st_size,hashlib.sha256(dst.read_bytes()).hexdigest())
