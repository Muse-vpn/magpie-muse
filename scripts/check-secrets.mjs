// Pre-push secret scan: fail if anything credential-shaped is in the repo.
// Run: node scripts/check-secrets.mjs
import { execFileSync } from "node:child_process";
import { readFileSync, statSync } from "node:fs";

const PATTERNS = [
  [/ghp_[A-Za-z0-9]{20,}/, "GitHub classic token"],
  [/github_pat_[A-Za-z0-9_]{20,}/, "GitHub fine-grained token"],
  [/hatch_(sess|vml|gw)=/, "Muse session cookie"],
  [/__Host-hatch/, "Muse one-tap cookie"],
  [/\bm2a_[0-9a-f]{16,}/, "muse2api API key"],
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----/, "private key"],
  [/\bsk-[A-Za-z0-9]{24,}/, "API secret key"],
];
const FORBIDDEN_PATHS = [/^\.env($|\.)/, /(^|\/)data\//, /accounts\.json$/, /\.pem$/, /\.key$/];

let files;
try {
  files = execFileSync("git", ["ls-files", "--cached", "--others", "--exclude-standard"], {
    encoding: "utf8",
  })
    .split("\n")
    .filter(Boolean);
} catch {
  files = ["index.mjs", "package.json", "README.md"];
}

let bad = 0;
for (const file of files) {
  if (file === "scripts/check-secrets.mjs") continue;
  if (FORBIDDEN_PATHS.some((re) => re.test(file))) {
    console.error(`FORBIDDEN PATH: ${file}`);
    bad++;
    continue;
  }
  let text;
  try {
    if (statSync(file).size > 2_000_000) continue;
    text = readFileSync(file, "utf8");
  } catch {
    continue;
  }
  for (const [re, label] of PATTERNS) {
    if (re.test(text)) {
      console.error(`SECRET? ${label} in ${file}`);
      bad++;
    }
  }
}
if (bad) {
  console.error(`check-secrets: ${bad} problem(s), do not push`);
  process.exit(1);
}
console.log(`check-secrets: clean (${files.length} files scanned)`);
