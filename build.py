"""Offline-capable binary build once requirements are installed."""
import hashlib
import importlib.metadata as md
import os
from pathlib import Path
import shutil
import subprocess
import sys
import zipfile

from PySide6.QtWidgets import QApplication
from design import brand
from base import VERSION
from make_web import build_html
src=Path(__file__).resolve().parent
build=Path(sys.argv[1]).resolve() if len(sys.argv)>1 else src/"build"
folder="RouteFold-"+VERSION+"-win-x64"
build.mkdir(parents=True,exist_ok=True)
# Build all artifacts from the same schema and parser revision.
offline=build/("RouteFold-"+VERSION+"-offline.html")
offline.write_text(build_html(),encoding="utf8",newline="\n")
app=QApplication([])
ico=build/"RouteFold.ico"
if not brand(256).save(str(ico),"ICO"):raise RuntimeError("Could not write application icon.")
app.quit()
out=build/"dist"
args=[sys.executable,"-m","PyInstaller","--noconfirm","--windowed","--onedir","--noupx",
      "--name","RouteFold","--icon",str(ico),"--paths",str(src),"--distpath",str(out),
      "--workpath",str(build/"work"),"--specpath",str(build),"--log-level","WARN",
      "--add-data",str(src/"assets"/"flight.svg")+os.pathsep+"assets",
      "--add-data",str(src/"docs"/"mark.svg")+os.pathsep+"docs",
      "--exclude-module","tkinter","--exclude-module","unittest",str(src/"app.py")]
subprocess.run(args,cwd=src,check=True)
base=out/"RouteFold"
licenses=base/"licenses"
licenses.mkdir(exist_ok=True)
for lib in ["shiboken6","PySide6-Essentials","PyYAML","psutil","pyinstaller"]:
    d=md.distribution(lib)
    for f in d.files or ():
        if "licenses/"in str(f) and "dist-info"in str(f):
            shutil.copyfile(d.locate_file(f),licenses/(lib+"-"+Path(f).name))
for f in (src/"notices").glob("*.txt"):shutil.copyfile(f,licenses/f.name)
shutil.copyfile(Path(sys.base_prefix)/"LICENSE.txt",licenses/"Python.txt")
for filename in ("LICENSE","README.md","第三方说明.md","使用说明.txt","requirements.txt"):
    if (src/filename).is_file():shutil.copyfile(src/filename,base/filename)
for image in ("desktop.png","web.png","first-use.png"):
    if (src/"assets"/image).is_file():
        (base/"assets").mkdir(exist_ok=True)
        shutil.copyfile(src/"assets"/image,base/"assets"/image)
shutil.copyfile(offline,base/("RouteFold-"+VERSION+"-offline.html"))
shutil.copyfile(src/"docs"/"vendor"/"js-yaml.LICENSE.txt",licenses/"js-yaml.LICENSE.txt")


def package(source,dst,root,allow):
    with zipfile.ZipFile(dst,"w",compression=zipfile.ZIP_DEFLATED,compresslevel=6)as f:
        for p in sorted(source.rglob("*")):
            sub=p.relative_to(source)
            if p.is_file() and allow(sub):
                if p.is_symlink() or source.resolve() not in p.resolve().parents:
                    raise ValueError("Package member must originate in the project")
                f.write(p,Path(root)/sub)
    with zipfile.ZipFile(dst)as f:
        assert not f.testzip()
    print(dst,dst.stat().st_size,hashlib.sha256(dst.read_bytes()).hexdigest())
# Keep release inputs explicit. A local configuration or diagnostic must never be shipped.
public=set("""
.gitattributes .gitignore LICENSE README.md 第三方说明.md 使用说明.txt requirements.txt
app.py base.py build.py design.py diagnostics.py dialogs.py engine.py handoff.py make_web.py
native.py records.py rf_tasks.py routing.py sources.py validation.py views.py web_catalog.py webcard.py
test_desktop.py test_handoff.py test_release.py test_routefold.py tests/web.test.cjs
assets/flight.svg assets/desktop.png assets/web.png assets/first-use.png
docs/.nojekyll docs/index.html docs/app.js docs/catalog.js docs/compiler.js docs/style.css docs/mark.svg
docs/vendor/js-yaml.min.js docs/vendor/js-yaml.LICENSE.txt
notices/GPL-3.0.txt notices/LGPL-3.0.txt notices/psutil.txt
""".split())
missing=sorted(s for s in public if not (src/s).is_file())
if missing:raise FileNotFoundError(", ".join(missing))
binary=build/(folder+".zip")
sources=build/("RouteFold-"+VERSION+"-src.zip")
package(base,binary,folder,lambda p:True)
package(src,sources,"RouteFold",lambda p:p.as_posix() in public)
checksums=build/("RouteFold-"+VERSION+"-SHA256SUMS.txt")
checksums.write_text("".join(hashlib.sha256(p.read_bytes()).hexdigest()+"  "+p.name+"\n"
                              for p in (binary,sources,offline)),encoding="ascii",newline="\n")
print("Binary:",base/"RouteFold.exe")
print("Checksums:",checksums)
