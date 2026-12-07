// В Pages встроенный Python-анализатор работает в отдельном потоке браузера.
self.onmessage = async ({ data: input }) => {
  try {
    const url = new URL(input);
    const match = url.pathname.match(/^\/([\w.-]+)\/([\w.-]+?)(?:\.git)?(?:\/tree\/(.+?))?\/?$/);
    if (url.origin !== "https://github.com" || !match || url.username || url.password)
      throw new Error("Укажите ссылку на публичный репозиторий GitHub.");
    const [, owner, repo, branch] = match;
    const api = "https://api.github.com/repos/" + owner + "/" + repo;
    async function read(url, raw = false) {
      const response = await fetch(url, {signal: AbortSignal.timeout(25000)});
      if (!response.ok) throw new Error("Ошибка загрузки (" + response.status + "). Проверьте ссылку и лимит GitHub API.");
      return raw ? response : response.json();
    }
    const commit = await read(api + "/commits/" + encodeURIComponent(branch || "HEAD"));
    const listing = await read(api + "/git/trees/" + commit.commit.tree.sha + "?recursive=1");
    if (listing.truncated) throw new Error("Дерево репозитория слишком велико.");
    const files = listing.tree.filter(f => f.type === "blob" && f.mode.startsWith("100") && /\.py$/i.test(f.path)
      && !f.path.split("/").some(part => ["", ".", "..", ".git", "__pycache__", "node_modules", ".venv", "venv", "env"].includes(part)));
    if (files.length > 500 || files.some(f => f.size > 1048576) || files.reduce((s,f) => s+f.size,0) > 15*1048576)
      throw new Error("Для этого размера репозитория используйте локальный анализатор.");
    importScripts("https://cdn.jsdelivr.net/pyodide/v0.27.7/full/pyodide.js");
    const py = await loadPyodide({indexURL:"https://cdn.jsdelivr.net/pyodide/v0.27.7/full/"});
    for (const name of ["report.py","sast.py"]) {
      py.FS.writeFile(name, await (await read("./" + name, true)).text());
    }
    py.FS.mkdir("/source");
    for (const file of files) {
      const path = "/source/" + file.path;
      py.FS.mkdirTree(path.slice(0, path.lastIndexOf("/")));
      const raw = await read("https://raw.githubusercontent.com/" + owner + "/" + repo + "/" + commit.sha + "/" + file.path.split("/").map(encodeURIComponent).join("/"), true);
      py.FS.writeFile(path, new Uint8Array(await raw.arrayBuffer()));
    }
    py.globals.set("repository", url.href);
    const json = py.runPython(`
import json
from sast import run_sast
from report import build_report
result = run_sast("/source")
for item in result.findings + result.errors:
    if item.get("target"):
        item["target"] = item["target"].removeprefix("/source/")
json.dumps(build_report({"github_repo":repository, "sast_engine":"builtin"}, [{"stage":"sast","action":"AST"}], [result]))
`);
    postMessage({report: JSON.parse(json)});
  } catch (error) { postMessage({error: error.message}); }
};
