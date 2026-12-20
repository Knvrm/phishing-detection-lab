let session = null;

let tfidfData = null;

window.addEventListener("load", async () => {
  const output = document.getElementById("output");
  if (!output) return; // На главной лаборатории модели загружаются по запросу.
  output.textContent = "Загрузка ONNX-модели...\n";

  const start = performance.now();

  try {
      await loadModel();
      output.textContent += "URL-модель загружена.\n";
    } catch (e) {
      output.textContent += "Ошибка загрузки URL-модели:\n" + e + "\n";
    }



  const end = performance.now();

  output.textContent += "\nВремя загрузки модели: " + (end - start).toFixed(2) + " ms\n";
});

async function loadModel() {
<!--      ort.env.wasm.wasmPaths = "/static/onnx/";-->
<!--      ort.env.wasm.numThreads = 1;-->

  if (!session) {
    session = await ort.InferenceSession.create(
      "/static/models/phishing_own_gb_model.onnx?v=3"
    );
  }

  return session;
}

function countSubstring(str, sub) {
  if (!sub) return 0;
  return (str.match(new RegExp(sub.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "g")) || []).length;
}

function countRegex(str, regex) {
  return (str.match(regex) || []).length;
}

function safeUrl(rawUrl) {
  try {
    return new URL(rawUrl);
  } catch (e) {
    return new URL("http://" + rawUrl);
  }
}

function getHostnameWithoutWww(hostname) {
  return hostname.toLowerCase().replace(/^www\./, "");
}

function isIpAddress(hostname) {
  const h = hostname.toLowerCase();

  // IPv4 обычный формат
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h)) return 1;

  // hexadecimal IP, пример: 0xC0.0xA8.0x00.0x01
  if (/^(0x[0-9a-f]+)(\.0x[0-9a-f]+){3}$/.test(h)) return 1;

  // decimal-only IP, пример: 3232235521
  if (/^\d{8,10}$/.test(h)) return 1;

  return 0;
}

function ratioDigits(str) {
  if (!str || str.length === 0) return 0;
  return countRegex(str, /\d/g) / str.length;
}

function getTld(hostname) {
  const parts = hostname.toLowerCase().split(".").filter(Boolean);
  if (parts.length < 2) return "";
  return parts[parts.length - 1];
}

function getDomainParts(hostname) {
  const parts = hostname.toLowerCase().split(".").filter(Boolean);

  const tld = parts.length >= 1 ? parts[parts.length - 1] : "";
  const domain = parts.length >= 2 ? parts[parts.length - 2] : "";
  const subdomains = parts.length > 2 ? parts.slice(0, -2) : [];

  return { parts, domain, tld, subdomains };
}

function tokenizeWords(str) {
  return str
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(w => w.length > 0);
}

function wordStats(words) {
  if (!words.length) {
    return {
      count: 0,
      shortest: 0,
      longest: 0,
      avg: 0
    };
  }

  const lengths = words.map(w => w.length);

  return {
    count: words.length,
    shortest: Math.min(...lengths),
    longest: Math.max(...lengths),
    avg: lengths.reduce((a, b) => a + b, 0) / lengths.length
  };
}

function charRepeat(url) {
  const matches = url.match(/([a-zA-Z0-9])\1+/g);
  if (!matches) return 0;

  return Math.max(...matches.map(m => m.length));
}

function abnormalSubdomain(hostname) {
  const { subdomains } = getDomainParts(hostname);

  for (const sub of subdomains) {
    // из статьи: w[w]?[0-9]*
    // то есть варианты типа w1, ww2, www3 считаем подозрительными
    if (/^w{1,3}\d*$/.test(sub) && sub !== "www") {
      return 1;
    }
  }

  return 0;
}

function hasPrefixSuffix(hostname) {
  const { domain } = getDomainParts(hostname);
  return domain.includes("-") ? 1 : 0;
}

function isRandomDomain(hostname) {
  const { domain } = getDomainParts(hostname);

  if (!domain || domain.length < 8) return 0;

  const vowels = countRegex(domain, /[aeiou]/g);
  const digits = countRegex(domain, /\d/g);
  const uniqueChars = new Set(domain.split("")).size;

  const vowelRatio = vowels / domain.length;
  const digitRatio = digits / domain.length;
  const uniqueRatio = uniqueChars / domain.length;

  // Эвристика, потому что в статье нет точной формулы.
  if (digitRatio > 0.3) return 1;
  if (vowelRatio < 0.2 && uniqueRatio > 0.6) return 1;
  if (uniqueRatio > 0.8 && vowelRatio < 0.35) return 1;

  return 0;
}

function isShorteningService(hostname) {
  const h = getHostnameWithoutWww(hostname);

  const shorteners = [
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly",
    "is.gd", "buff.ly", "adf.ly", "bit.do", "cutt.ly",
    "rebrand.ly", "shorturl.at", "s.id", "lnkd.in",
    "db.tt", "qr.ae", "soo.gd", "v.gd", "shorte.st",
    "bc.vc", "u.to", "x.co", "tr.im", "cli.gs"
  ];

  return shorteners.includes(h) ? 1 : 0;
}

function phishHints(url) {
  const hints = [
    "wp", "login", "includes", "admin", "content", "site",
    "images", "js", "alibaba", "css", "myaccount", "dropbox",
    "themes", "plugins", "signin", "view",

    "account", "secure", "update", "verify", "confirm",
    "bank", "payment", "wallet", "password", "auth",
    "support", "security", "webscr", "ebayisapi",
    "paypal", "billing", "invoice", "recover", "unlock"
  ];

  const lower = url.toLowerCase();
  let count = 0;

  for (const hint of hints) {
    if (lower.includes(hint)) count++;
  }

  return count;
}

function extractFeatures(rawUrl) {
  rawUrl = rawUrl.trim().replace(/&amp;/g, "&");
  const parsed = safeUrl(rawUrl);

  let url = parsed.href.toLowerCase();

  if (
    parsed.pathname === "/" &&
    !rawUrl.trim().endsWith("/") &&
    !parsed.search &&
    !parsed.hash
  ) {
    url = url.slice(0, -1);
  }
  const hostname = parsed.hostname.toLowerCase();
  const pathname = parsed.pathname.toLowerCase();

  const { parts, domain, tld, subdomains } = getDomainParts(hostname);

  const rawWithoutProtocol = url
    .replace(/^https?:\/\//, "")
    .replace(new RegExp("\\." + tld + "(?=/|$)", "g"), "");

  const rawWords = tokenizeWords(rawWithoutProtocol);
  const hostWords = tokenizeWords(hostname);
  const pathWords = tokenizeWords(pathname);

  const rawStats = wordStats(rawWords);
  const hostStats = wordStats(hostWords);
  const pathStats = wordStats(pathWords);

  const subdomainPart = subdomains.join(".");

  return [
    url.length,                                      // length_url
    hostname.length,                                 // length_hostname
    isIpAddress(hostname),                           // ip

    countSubstring(url, "."),                        // nb_dots
    countSubstring(url, "-"),                        // nb_hyphens
    countSubstring(url, "@"),                        // nb_at
    countSubstring(url, "?"),                        // nb_qm
    countSubstring(url, "&"),                        // nb_and
    countSubstring(url, "="),                        // nb_eq
    countSubstring(url, "_"),                        // nb_underscore
    countSubstring(url, "%"),                        // nb_percent
    countSubstring(url, "/"),                        // nb_slash
    countSubstring(url, ":"),                        // nb_colon

    countSubstring(pathname, ".com"),                     // nb_com
    Math.max(countSubstring(url, "//") - 1, 0),      // nb_dslash

    pathname.includes("http") ? 1 : 0,               // http_in_path

    // В твоём датасете https_token, судя по значениям, означает наличие "https" в hostname,
    // а не протокол https. Поэтому для обычного https://site.com будет 0.
    hostname.includes("https") ? 1 : 0,              // https_token

    ratioDigits(url),                                // ratio_digits_url
    ratioDigits(hostname),                           // ratio_digits_host

    hostname.includes("xn--") ? 1 : 0,               // punycode

    tld && pathname.includes(tld) ? 1 : 0,           // tld_in_path
    tld && subdomainPart.includes(tld) ? 1 : 0,      // tld_in_subdomain

    abnormalSubdomain(hostname),                     // abnormal_subdomain

    // По датасету похоже, что считается количество частей hostname,
    // например www.todayshomeowner.com = 3.
    Math.max(parts.length - 1, 0),                                   // nb_subdomains

    hasPrefixSuffix(hostname),                       // prefix_suffix
    isRandomDomain(hostname),                        // random_domain
    isShorteningService(hostname),                   // shortening_service

    rawStats.count,                                  // length_words_raw
    charRepeat(url),                                 // char_repeat

    hostStats.shortest,                              // shortest_word_host
    hostStats.longest,                               // longest_word_host
    pathStats.longest,                               // longest_word_path
    pathStats.avg,                                   // avg_word_path

    phishHints(url)                                 // phish_hints
  ];
}

async function predictUrl() {
  const output = document.getElementById("output");
  const rawUrl = document.getElementById("urlInput").value;

  try {

    const features = extractFeatures(rawUrl);

<!--        output.textContent += "Features:\n";-->
<!--        output.textContent += JSON.stringify(features, null, 2) + "\n\n";-->

    const currentSession = await loadModel();

    const inputName = currentSession.inputNames[0];
    const labelName = currentSession.outputNames[0];
    const probabilityName = currentSession.outputNames[1];

    const tensor = new ort.Tensor(
      "float32",
      new Float32Array(features),
      [1, features.length]
    );

    const start = performance.now();

    const results = await currentSession.run({
      [inputName]: tensor
    });
    const end = performance.now();

    output.textContent += "\nВремя обработки ссылки: " + (end - start).toFixed(2) + " ms\n";

    const label = Number(results[labelName].data[0]);
    const probabilities = results[probabilityName].data;

    const legitimateProb = probabilities[0];
    const phishingProb = probabilities[1];

    output.textContent += "Вероятность легитимности: " + legitimateProb + "\n";
    output.textContent += "Вероятность фишинга: " + phishingProb + "\n\n";

    if (phishingProb >= 0.7) {
      output.textContent += "Результат: Фишинг";
    } else if (phishingProb >= 0.4) {
      output.textContent += "Результат: Подозрительно";
    } else {
      output.textContent += "Результат: Легитимно";
    }

  } catch (error) {
    output.textContent += "\nERROR:\n" + error;
    console.error(error);
  }
}
function arraysDiff(a, b) {
const diffs = [];

for (let i = 0; i < a.length; i++) {
  const av = Number(a[i]);
  const bv = Number(b[i]);

  if (Math.abs(av - bv) > 0.000001) {
    diffs.push({
      index: i,
      js: av,
      dataset: bv
    });
  }
}

return diffs;
}

async function checkDatasetSamples() {
const output = document.getElementById("output");

output.textContent = "Loading dataset samples...\n";

const response = await fetch("/static/test_samples.json");
const samples = await response.json();

let okCount = 0;
let badCount = 0;

for (const sample of samples) {
  const jsFeatures = extractFeatures(sample.url);
  const diffs = arraysDiff(jsFeatures, sample.features);

  output.textContent += "\n==============================\n";
  output.textContent += "Index: " + sample.sample_index + "\n";
  output.textContent += "URL: " + sample.url + "\n";

  if (diffs.length === 0) {
    output.textContent += "Features: OK\n";
    okCount++;
  } else {
    output.textContent += "Features: MISMATCH\n";
    output.textContent += "Diffs:\n";

    for (const diff of diffs) {
      output.textContent +=
        sample.feature_names[diff.index] +
        " | JS=" + diff.js +
        " | dataset=" + diff.dataset + "\n";
    }

    badCount++;
  }
}

output.textContent += "\n==============================\n";
output.textContent += "TOTAL OK: " + okCount + "\n";
output.textContent += "TOTAL MISMATCH: " + badCount + "\n";
}

async function predictUrlScore(rawUrl, { bypassTrusted = true } = {}) {
if (bypassTrusted) await ensureTrustedDomainsLoaded();
// Ранний выход: доверенный URL не требует извлечения признаков и запуска ONNX.
const trustCheck = checkTrustedUrl(rawUrl);
if (bypassTrusted && trustCheck.trusted) return 0;

const features = extractFeatures(rawUrl);

const currentSession = await loadModel();

const inputName = currentSession.inputNames[0];
const labelName = currentSession.outputNames[0];
const probabilityName = currentSession.outputNames[1];

const tensor = new ort.Tensor(
  "float32",
  new Float32Array(features),
  [1, features.length]
);

const results = await currentSession.run({
  [inputName]: tensor
});

const probabilities = results[probabilityName].data;

const legitimateProb = probabilities[0];
const phishingProb = probabilities[1];

return phishingProb;
}

let detailedResults = []

async function runDatasetTest() {
detailedResults = []
const statusEl = document.getElementById("testStatus");
const resultsEl = document.getElementById("testResults");

statusEl.textContent = "Загрузка выборки...";
resultsEl.textContent = "";

const sampleUrl = document.querySelector(".container").dataset.urlSample;
const response = await fetch(sampleUrl);

console.log("CSV response:", response.status, response.url);

if (!response.ok) {
  statusEl.textContent = "Ошибка загрузки CSV";
  resultsEl.textContent = `HTTP status: ${response.status}`;
  return;
}

const csvText = await response.text();

console.log("Размер CSV:", csvText.length);
console.log("CSV text:", csvText);

const rows = csvText
  .split("\n")
  .slice(1)
  .map(row => row.trim())
  .filter(Boolean);

statusEl.textContent = `Загружено строк: ${rows.length}`;

let TP = 0;
let TN = 0;
let FP = 0;
let FN = 0;

for (let i = 0; i < rows.length; i++) {
  const [url, label] = rows[i].split(",");

  statusEl.textContent = `Проверка ${i + 1} из ${rows.length}: ${url}`;

  const originalScore = await predictUrlScore(url.trim());

  const adjustment = adjustPhishingScore(url.trim(), originalScore);
  const score = adjustment.adjustedScore;

  const predictedLabel = score >= 0.5 ? "phishing" : "legitimate";
  const trueLabel = normalizeLabel(label);

  if (predictedLabel === "phishing" && trueLabel === "phishing") TP++;
  else if (predictedLabel === "legitimate" && trueLabel === "legitimate") TN++;
  else if (predictedLabel === "phishing" && trueLabel === "legitimate") FP++;
  else if (predictedLabel === "legitimate" && trueLabel === "phishing") FN++;

  const isCorrect = predictedLabel === trueLabel;

  detailedResults.push({
    url: url.trim(),
    trueLabel: trueLabel,
    originalScore: originalScore,
    adjustedScore: score,
    appliedRules: adjustment.rules.join("|"),
    predictedLabel: predictedLabel,
    isCorrect: isCorrect
  });

  await new Promise(resolve => setTimeout(resolve, 0));
}

const total = TP + TN + FP + FN;
const correct = TP + TN;
const incorrect = FP + FN;

const accuracy = correct / total;
const precision = TP / ((TP + FP) || 1);
const recall = TP / ((TP + FN) || 1);
const f1 = 2 * precision * recall / ((precision + recall) || 1);

statusEl.textContent = "Проверка завершена";

resultsEl.textContent = `
Всего проверено: ${total}

Правильно: ${correct}
Неправильно: ${incorrect}

TP: ${TP}
TN: ${TN}
FP: ${FP}
FN: ${FN}

Accuracy: ${(accuracy * 100).toFixed(2)}%
Precision: ${(precision * 100).toFixed(2)}%
Recall: ${(recall * 100).toFixed(2)}%
F1-score: ${(f1 * 100).toFixed(2)}%
`;
}

function normalizeLabel(label) {
label = label.trim().toLowerCase();

if (label === "phishing" || label === "bad" || label === "malicious" || label === "1") {
  return "phishing";
}

return "legitimate";
}

function downloadDetailedResults() {
if (!detailedResults.length) {
  alert("Сначала запусти проверку");
  return;
}

const header = [
  "url",
  "true_label",
  "original_score",
  "adjusted_score",
  "applied_rules",
  "predicted_label",
  "is_correct"
];

const rows = detailedResults.map(row => [
  escapeCsv(row.url),
  row.trueLabel,
  row.originalScore,
  row.adjustedScore,
  escapeCsv(row.appliedRules),
  row.predictedLabel,
  row.isCorrect
]);

const csvContent = [
  header.join(","),
  ...rows.map(row => row.join(","))
].join("\n");

const blob = new Blob([csvContent], {
  type: "text/csv;charset=utf-8;"
});

const link = document.createElement("a");
link.href = URL.createObjectURL(blob);
link.download = "url_model_test_results.csv";
link.click();

URL.revokeObjectURL(link.href);
}

function escapeCsv(value) {
if (value === null || value === undefined) return "";

const stringValue = String(value);

if (
  stringValue.includes(",") ||
  stringValue.includes('"') ||
  stringValue.includes("\n")
) {
  return `"${stringValue.replace(/"/g, '""')}"`;
}

return stringValue;
}

// Белый список официальных сервисных доменов. Это отдельный ранний этап:
// совпадение проверяется до извлечения признаков и запуска URL-модели.
// Разрешены только перечисленные домены и их DNS-поддомены; substring-match нет.
// Основной список загружается из static/data/trusted_domains.json.
// Встроенный резервный набор нужен для старых страниц и при недоступности JSON.
let trustedDomains = new Set(["2gis.com", "2gis.ru", "acm.org", "adidas.com", "adobe.com", "agoda.com", "aif.ru", "airbnb.com", "alfabank.ru", "alibaba.com", "aliexpress.com", "aliexpress.ru", "aljazeera.com", "amazon.ca", "amazon.co.jp", "amazon.co.uk", "amazon.com", "amazon.de", "amazon.fr", "amd.com", "anilist.co", "apache.org", "apnews.com", "apple.com", "arbitr.ru", "archive.org", "arxiv.org", "asana.com", "atlassian.com", "auto.ru", "autodesk.com", "aviasales.ru", "avito.ru", "baidu.com", "banki.ru", "bbc.co.uk", "bbc.com", "beeline.ru", "behance.net", "berkeley.edu", "bestbuy.com", "binance.com", "bing.com", "bitbucket.org", "bloomberg.com", "bluesky.app", "bolt.eu", "booking.com", "box.com", "brave.com", "britannica.com", "bsky.app", "business-gazeta.ru", "cam.ac.uk", "canva.com", "cdc.gov", "cdek.ru", "championat.asia", "championat.com", "chess.com", "cian.ru", "cisco.com", "citilink.ru", "cnbc.com", "cnn.com", "coinbase.com", "consultant.ru", "cornell.edu", "coursera.org", "crates.io", "crunchyroll.com", "dailymotion.com", "debian.org", "deezer.com", "developer.mozilla.org", "deviantart.com", "discord.com", "discord.gg", "disneyplus.com", "dns-shop.ru", "docker.com", "docker.io", "docs.rs", "doi.org", "domclick.ru", "dribbble.com", "drive.google.com", "drom.ru", "dropbox.com", "duckduckgo.com", "duolingo.com", "dw.com", "dzen.ru", "e.mail.ru", "ea.com", "ebay.co.uk", "ebay.com", "ebay.de", "ecosia.org", "edx.org", "eldorado.ru", "elpais.com", "epicgames.com", "etsy.com", "europa.eu", "expedia.com", "facebook.com", "fandom.com", "fb.com", "figma.com", "finuslugi.ru", "flamp.ru", "fns.gov.ru", "forbes.com", "forbes.ru", "france24.com", "ft.com", "garant.ru", "gazeta.ru", "gazprombank.ru", "giphy.com", "github.com", "gitlab.com", "golang.org", "goodreads.com", "google.ca", "google.co.in", "google.co.jp", "google.co.uk", "google.com", "google.com.au", "google.com.br", "google.com.hk", "google.com.tr", "google.de", "google.es", "google.fr", "google.it", "google.nl", "google.ru", "gosuslugi.ru", "gov.uk", "government.ru", "grammarly.com", "habr.com", "habr.ru", "harvard.edu", "hh.ru", "homedepot.com", "hubspot.com", "hulu.com", "ibm.com", "icloud.com", "ieee.org", "ikea.com", "imdb.com", "imgur.com", "independent.co.uk", "instagram.com", "intel.com", "interfax.ru", "irecommend.ru", "ivi.ru", "jetbrains.com", "kad.arbitr.ru", "khanacademy.org", "kinopoisk.ru", "kommersant.ru", "kontur.ru", "kp.ru", "kraken.com", "kremlin.ru", "kubernetes.io", "lamoda.ru", "lemanapro.ru", "lemonde.fr", "lenta.ru", "leroymerlin.ru", "letterboxd.com", "lichess.org", "line.me", "linkedin.com", "live.com", "mail.ru", "maps.google.com", "market.yandex.ru", "mastodon.social", "matchtv.ru", "max.com", "mchs.gov.ru", "mega.nz", "megafon.ru", "megamarket.ru", "microsoft.com", "microsoftonline.com", "mil.ru", "minecraft.net", "minfin.gov.ru", "minobrnauki.gov.ru", "miro.com", "mit.edu", "mojang.com", "monday.com", "more.tv", "mos.ru", "mosreg.ru", "mozilla.org", "mts.ru", "music.apple.com", "mvideo.ru", "myanimelist.net", "nalog.ru", "nasa.gov", "nationalgeographic.com", "nature.com", "netflix.com", "nexusmods.com", "nih.gov", "nike.com", "nintendo.com", "nist.gov", "noaa.gov", "nodejs.org", "notion.so", "npmjs.com", "npr.org", "nvidia.com", "nytimes.com", "office.com", "ok.ru", "okko.tv", "onedrive.live.com", "onetwotrip.com", "onlinetrade.ru", "openstreetmap.org", "oracle.com", "ostrovok.ru", "otzovik.com", "outlook.com", "ox.ac.uk", "ozon.ru", "paramountplus.com", "paypal.com", "peacocktv.com", "petrovich.ru", "pexels.com", "php.net", "pikabu.ru", "pinterest.com", "pixabay.com", "pixiv.net", "playstation.com", "playstation.net", "pleer.ru", "pochta.ru", "premier.one", "primevideo.com", "princeton.edu", "proton.me", "protonmail.com", "pubmed.ncbi.nlm.nih.gov", "pypi.org", "python.org", "quizlet.com", "qwant.com", "rambler.ru", "rbc.ru", "re-store.ru", "readthedocs.io", "reddit.com", "redhat.com", "researchgate.net", "reuters.com", "revolut.com", "ria.ru", "riotgames.com", "roblox.com", "rostelecom.ru", "rubygems.org", "rust-lang.org", "rutube.ru", "ryanair.com", "salesforce.com", "sber.ru", "sberbank.ru", "sciencedirect.com", "sdek.ru", "sharepoint.com", "shein.com", "shikimori.io", "shikimori.one", "shopify.com", "signal.org", "skillshare.com", "slack.com", "snapchat.com", "soundcloud.com", "sovsport.ru", "spiegel.de", "sport-express.ru", "sportmaster.ru", "sports.ru", "spotify.com", "springer.com", "sravni.ru", "stackexchange.com", "stackoverflow.com", "stanford.edu", "start.ru", "startpage.com", "steamcommunity.com", "steampowered.com", "stripe.com", "superjob.ru", "t.me", "target.com", "tbank.ru", "teams.microsoft.com", "techcrunch.com", "tele2.ru", "telegram.org", "telegraph.co.uk", "temu.com", "theguardian.com", "theverge.com", "threads.com", "threads.net", "tiktok.com", "time.com", "tinkoff.ru", "tproger.ru", "trello.com", "trip.com", "tripadvisor.com", "tumblr.com", "tutu.ru", "twitch.tv", "twitter.com", "uber.com", "ubisoft.com", "ubuntu.com", "udemy.com", "un.org", "unesco.org", "unsplash.com", "usa.gov", "vc.ru", "vedomosti.ru", "viber.com", "vimeo.com", "vk.com", "vk.ru", "vkvideo.ru", "vseinstrumenti.ru", "vtb.ru", "w3.org", "wa.me", "walmart.com", "washingtonpost.com", "wb.ru", "webex.com", "wechat.com", "whatsapp.com", "whatwg.org", "whitehouse.gov", "who.int", "wikimedia.org", "wikipedia.org", "wildberries.ru", "wired.com", "wise.com", "worldbank.org", "wsj.com", "x.com", "xbox.com", "xboxlive.com", "ya.ru", "yahoo.com", "yandex.com", "yandex.net", "yandex.ru", "youtu.be", "youtube.com", "zakupki.gov.ru", "zendesk.com", "zoho.com", "zoom.com", "zoom.us"]);
let trustedDomainSources = new Map();
let trustedDomainsLoaded = false;
let trustedDomainsLoadPromise = null;

async function ensureTrustedDomainsLoaded() {
  if (trustedDomainsLoaded) return;
  if (trustedDomainsLoadPromise) return trustedDomainsLoadPromise;
  trustedDomainsLoadPromise = (async () => {
    try {
      const url = window.TRUSTED_DOMAINS_URL || "/static/data/trusted_domains.json";
      const response = await fetch(url, { cache: "no-store" });
      if (!response.ok) throw new Error("HTTP " + response.status);
      const data = await response.json();
      const entries = Array.isArray(data.domains) ? data.domains : [];
      const loaded = new Set();
      for (const entry of entries) {
        const domain = String(typeof entry === "string" ? entry : entry.domain || "")
          .trim().toLowerCase().replace(/^\.+|\.+$/g, "");
        if (!domain || domain.includes("/") || domain.includes("..")) continue;
        loaded.add(domain);
        if (entry && typeof entry === "object" && entry.source) trustedDomainSources.set(domain, entry.source);
      }
      if (loaded.size) trustedDomains = loaded;
      window.TRUSTED_DOMAINS_META = data.metadata || {};
    } catch (error) {
      console.warn("Не удалось загрузить расширенный белый список; используется встроенный набор:", error);
    } finally {
      trustedDomainsLoaded = true;
    }
  })();
  return trustedDomainsLoadPromise;
}

function isTrustedDomain(hostname) {
  const h = String(hostname || "").toLowerCase().replace(/\.$/, "");
  if (!h || h.includes("..")) return false;
  for (const domain of trustedDomains) {
    if (h === domain || h.endsWith("." + domain)) return true;
  }
  return false;
}

function checkTrustedUrl(rawUrl) {
  try {
    const parsed = safeUrl(rawUrl);
    const hostname = parsed.hostname.toLowerCase().replace(/\.$/, "");
    const trusted = isTrustedDomain(hostname);
    return { trusted, hostname, source: trustedDomainSources.get(hostname) || "curated/popularity allowlist" };
  } catch (_) {
    return { trusted: false, hostname: "", source: "" };
  }
}


const trustedBrands = [
"google",
"youtube",
"github",
"microsoft",
"apple",
"paypal",
"amazon",
"facebook",
"instagram",
"netflix",
"office",
"outlook"
];

function hasTrustedBrandAbuse(hostname) {
  const h = String(hostname || "").toLowerCase();
  if (isTrustedDomain(h)) return 0;
  for (const brand of trustedBrands) {
    if (h.split(".").some(label => label.includes(brand))) return 1;
  }
  return 0;
}

function isEducationOrGovernmentDomain(hostname) {
const h = hostname.toLowerCase();

if (
  h.endsWith(".edu") ||
  h.includes(".edu.") ||
  h.endsWith(".gov") ||
  h.includes(".gov.") ||
  h.endsWith(".ac.") ||
  h.includes(".ac.")
) {
  return 1;
}

return 0;
}

function isHighlyRandomDomain(hostname) {
const { domain } = getDomainParts(hostname);

if (!domain || domain.length < 10) return 0;

const vowels = countRegex(domain, /[aeiou]/g);
const digits = countRegex(domain, /\d/g);
const uniqueChars = new Set(domain.split("")).size;

const vowelRatio = vowels / domain.length;
const digitRatio = digits / domain.length;
const uniqueRatio = uniqueChars / domain.length;

const hasLongConsonantRun =
  /[bcdfghjklmnpqrstvwxyz]{5,}/.test(domain);

if (digitRatio > 0.35) return 1;
if (vowelRatio < 0.18 && hasLongConsonantRun) return 1;
if (uniqueRatio > 0.85 && vowelRatio < 0.20 && domain.length > 14) return 1;

return 0;
}

function adjustPhishingScore(rawUrl, phishingProb) {
const parsed = safeUrl(rawUrl);
const hostname = parsed.hostname.toLowerCase();

let adjustedScore = phishingProb;
const rules = [];

if (checkTrustedUrl(rawUrl).trusted) {
  adjustedScore -= 0.25;
  rules.push("trusted_domain:-0.25");
}

if (isEducationOrGovernmentDomain(hostname)) {
  adjustedScore -= 0.08;
  rules.push("edu_gov_domain:-0.08");
}

if (hasTrustedBrandAbuse(hostname)) {
  adjustedScore += 0.30;
  rules.push("trusted_brand_abuse:+0.30");
}

if (isHighlyRandomDomain(hostname)) {
  adjustedScore += 0.2;
  rules.push("high_random_domain:+0.2");
}

adjustedScore = Math.max(0, Math.min(1, adjustedScore));

return {
  originalScore: phishingProb,
  adjustedScore: adjustedScore,
  rules: rules
};
}

async function predictTextScore(messageText) {
  const modelData = await loadTextModel();

  const vector = textToTfidfVector(messageText);

  let z = modelData.intercept;

  for (let i = 0; i < vector.length; i++) {
    if (vector[i] !== 0) {
      z += vector[i] * modelData.coef[i];
    }
  }

  const probability = 1 / (1 + Math.exp(-z));

  return probability;
}

async function checkMessage() {
  const output = document.getElementById("textOutput");
  const messageText = document.getElementById("messageInput").value;

  output.textContent = "Проверка текста сообщения...\n";

  try {
    console.log("checkMessage started");

    const score = await predictTextScore(messageText);

    console.log("checkMessage score:", score);

    output.textContent += "Вероятность фишинга: " + score + "\n\n";

    if (score >= 0.7) {
      output.textContent += "Результат: Фишинг";
    } else if (score >= 0.4) {
      output.textContent += "Результат: Подозрительно";
    } else {
      output.textContent += "Результат: Легитимно";
    }

  } catch (error) {
    console.error("checkMessage error object:", error);
    console.error("checkMessage error message:", error?.message);
    console.error("checkMessage error stack:", error?.stack);

    output.textContent += "\nERROR:\n" + error;
  }
}

function preprocessMessage(text) {
  text = text.toLowerCase();

  text = text.replace(/�/g, " ");

  text = text.replace(
    /(https?:\/\/\S+|www\.\S+|\b[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\S*)/g,
    " URL_TOKEN "
  );

  text = text.replace(
    /\S+@\S+/g,
    " EMAIL_TOKEN "
  );

  text = text.replace(
    /\b\d{5,}\b/g,
    " PHONE_TOKEN "
  );

  text = text.replace(/\s+/g, " ").trim();

  return text;
}

function tokenizeText(text) {
  return text
    .split(/[^a-zA-Z0-9_]+/)
    .filter(token => token.length >= 2);
}

function makeNgrams(tokens) {
  const ngrams = [];

  // unigrams
  for (let i = 0; i < tokens.length; i++) {
    ngrams.push(tokens[i]);
  }

  // bigrams
  for (let i = 0; i < tokens.length - 1; i++) {
    ngrams.push(tokens[i] + " " + tokens[i + 1]);
  }

  return ngrams;
}

function textToTfidfVector(text) {
  const processed = preprocessMessage(text);
  const tokens = tokenizeText(processed);
  const ngrams = makeNgrams(tokens);

  const vocab = textModelData.vocabulary;
  const idf = textModelData.idf;

  const vectorSize = Object.keys(vocab).length;
  const vector = new Float32Array(vectorSize);

  const counts = {};

  for (const term of ngrams) {
    if (vocab[term] !== undefined) {
      counts[term] = (counts[term] || 0) + 1;
    }
  }

  for (const term in counts) {
    const index = vocab[term];
    vector[index] = counts[term] * idf[index];
  }

  let norm = 0;

  for (let i = 0; i < vector.length; i++) {
    norm += vector[i] * vector[i];
  }

  norm = Math.sqrt(norm);

  if (norm > 0) {
    for (let i = 0; i < vector.length; i++) {
      vector[i] /= norm;
    }
  }

  return vector;
}

let textModelData = null;

async function loadTextModel() {
  if (!textModelData) {
    const response = await fetch("/static/models/text_model_data.json?v=1");

    if (!response.ok) {
      throw new Error("Text model JSON loading failed: HTTP " + response.status);
    }

    textModelData = await response.json();

    console.log("Text model JSON loaded");
    console.log("Vocabulary size:", Object.keys(textModelData.vocabulary).length);
    console.log("Coef size:", textModelData.coef.length);
  }

  return textModelData;
}