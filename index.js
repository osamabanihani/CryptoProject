// ---------- Key descriptions (hint text) ----------
const keyDescriptions = {
  caesar: "Caesar: key = shift number (EX: 3).",
  base64: "Base64: No key is needed, the text is converted to text.",
  aes: "AES: Any text as a (secret) key-use the same key for encryption and decryption.",
  des: "DES:A key with exactly 8 letters.",
  vernam: "Vernam: The text and key must be bits (0/1) and of the same length.",
  vigenere: "Vigenère:A text key (letters only), repeated over the text.",
  playfair: "Playfair:Text key (sentence/word), I and J are considered a single letter.",
  hill: "Hill 2×2: A fixed array is used in the code; no key is needed here..",
  railfence: "Rail Fence: The key is the number of rails, such as 2 or 3..",
  columnar: "Columnar: A short text key, used to sort columns.",
  monoalphabetic: "Monoalphabetic: A key is a complete switch for the alphabet A-Z length 26.",
  polyalphabetic: "Polyalphabetic: Similar to Vigenère, a text key that repeats.",
  autokey: "Autokey: A key that begins with a word, and is completed from the original text..",
  elgamal: "ElGamal: This is a tutorial demo; the numbers here are fixed within the code.."
};

const algoSelect = document.getElementById("algorithm");
const keyHint = document.getElementById("keyHint");

function updateHint() {
  const algo = algoSelect.value;
  keyHint.textContent = keyDescriptions[algo] || "";
}
algoSelect.addEventListener("change", updateHint);
updateHint();

/* ---------------------- Caesar ---------------------- */
function caesarCipherEncrypt(text, shift) {
  if (isNaN(shift)) shift = 0;
  return text.replace(/[a-z]/gi, (char) => {
    const start = char <= "Z" ? 65 : 97;
    return String.fromCharCode(
      ((char.charCodeAt(0) - start + shift) % 26) + start
    );
  });
}

function caesarCipherDecrypt(text, shift) {
  return caesarCipherEncrypt(text, 26 - (shift % 26));
}

/* ---------------------- Base64 ---------------------- */
function base64Encrypt(text) {
  return btoa(text);
}

function base64Decrypt(text) {
  try {
    return atob(text);
  } catch (e) {
    return "Invalid Base64!";
  }
}

/* ------------------------ AES ----------------------- */
function aesEncrypt(text, key) {
  try {
    return CryptoJS.AES.encrypt(text, key).toString();
  } catch (e) {
    return "AES Encryption error: " + e.message;
  }
}

function aesDecrypt(cipherText, key) {
  try {
    const bytes = CryptoJS.AES.decrypt(cipherText, key);
    const decrypted = bytes.toString(CryptoJS.enc.Utf8);
    return decrypted || "AES Decryption failed (wrong key or input).";
  } catch (e) {
    return "AES Decryption error: " + e.message;
  }
}

/* ------------------------ DES ----------------------- */
function desEncrypt(text, key) {
  if (key.length !== 8) {
    return "DES key must be exactly 8 characters.";
  }
  try {
    return CryptoJS.DES.encrypt(text, CryptoJS.enc.Utf8.parse(key), {
      mode: CryptoJS.mode.ECB,
      padding: CryptoJS.pad.Pkcs7
    }).toString();
  } catch (e) {
    return "DES Encryption error: " + e.message;
  }
}

function desDecrypt(cipherText, key) {
  if (key.length !== 8) {
    return "DES key must be exactly 8 characters.";
  }
  try {
    const bytes = CryptoJS.DES.decrypt(cipherText, CryptoJS.enc.Utf8.parse(key), {
      mode: CryptoJS.mode.ECB,
      padding: CryptoJS.pad.Pkcs7
    });
    const decrypted = bytes.toString(CryptoJS.enc.Utf8);
    return decrypted || "DES Decryption failed (wrong key or input).";
  } catch (e) {
    return "DES Decryption error: " + e.message;
  }
}

/* ----------------------- Vernam --------------------- */
// text & key must be bit strings of same length
function vernamEncrypt(bits, key) {
  if (bits.length !== key.length) {
    return "Key length must equal text length (in bits).";
  }
  return bits
    .split("")
    .map((b, i) => (b === key[i] ? "0" : "1"))
    .join("");
}

function vernamDecrypt(bits, key) {
  return vernamEncrypt(bits, key); // same operation
}

/* ---------------------- Vigenère -------------------- */
function vigenereEncrypt(text, key) {
  key = key.toLowerCase().replace(/[^a-z]/g, "");
  if (!key) return "Invalid key for Vigenère.";
  let k = 0;
  return text.replace(/[a-z]/gi, (char) => {
    const start = char <= "Z" ? 65 : 97;
    const shift = key[k++ % key.length].charCodeAt(0) - 97;
    return String.fromCharCode(
      ((char.charCodeAt(0) - start + shift) % 26) + start
    );
  });
}

function vigenereDecrypt(text, key) {
  key = key.toLowerCase().replace(/[^a-z]/g, "");
  if (!key) return "Invalid key for Vigenère.";
  let k = 0;
  return text.replace(/[a-z]/gi, (char) => {
    const start = char <= "Z" ? 65 : 97;
    const shift = key[k++ % key.length].charCodeAt(0) - 97;
    return String.fromCharCode(
      ((char.charCodeAt(0) - start - shift + 26) % 26) + start
    );
  });
}

/* ---------------------- Playfair -------------------- */
function playfairEncrypt(plainText, key) {
  plainText = plainText
    .toUpperCase()
    .replace(/[^A-Z]/g, "")
    .replace(/J/g, "I");
  if (!plainText) return "";
  const keyMatrix = generatePlayfairKeyMatrix(key);
  const digraphs = makePlayfairDigraphs(plainText);
  let result = "";

  digraphs.forEach(([a, b]) => {
    const [r1, c1] = findInMatrix(a, keyMatrix);
    const [r2, c2] = findInMatrix(b, keyMatrix);

    if (r1 === r2) {
      result += keyMatrix[r1][(c1 + 1) % 5];
      result += keyMatrix[r2][(c2 + 1) % 5];
    } else if (c1 === c2) {
      result += keyMatrix[(r1 + 1) % 5][c1];
      result += keyMatrix[(r2 + 1) % 5][c2];
    } else {
      result += keyMatrix[r1][c2];
      result += keyMatrix[r2][c1];
    }
  });

  return result;
}

function playfairDecrypt(cipherText, key) {
  cipherText = cipherText
    .toUpperCase()
    .replace(/[^A-Z]/g, "")
    .replace(/J/g, "I");
  if (!cipherText) return "";
  const keyMatrix = generatePlayfairKeyMatrix(key);
  const digraphs = makePlayfairDigraphs(cipherText);
  let result = "";

  digraphs.forEach(([a, b]) => {
    const [r1, c1] = findInMatrix(a, keyMatrix);
    const [r2, c2] = findInMatrix(b, keyMatrix);

    if (r1 === r2) {
      result += keyMatrix[r1][(c1 - 1 + 5) % 5];
      result += keyMatrix[r2][(c2 - 1 + 5) % 5];
    } else if (c1 === c2) {
      result += keyMatrix[(r1 - 1 + 5) % 5][c1];
      result += keyMatrix[(r2 - 1 + 5) % 5][c2];
    } else {
      result += keyMatrix[r1][c2];
      result += keyMatrix[r2][c1];
    }
  });

  return result;
}

function generatePlayfairKeyMatrix(key) {
  key = key
    .toUpperCase()
    .replace(/[^A-Z]/g, "")
    .replace(/J/g, "I");
  let used = "";
  for (const ch of key) {
    if (!used.includes(ch)) used += ch;
  }
  const alphabet = "ABCDEFGHIKLMNOPQRSTUVWXYZ"; // Without J
  for (const ch of alphabet) {
    if (!used.includes(ch)) used += ch;
  }
  const matrix = [];
  for (let i = 0; i < 25; i += 5) {
    matrix.push(used.slice(i, i + 5).split(""));
  }
  return matrix;
}

function makePlayfairDigraphs(text) {
  const pairs = [];
  for (let i = 0; i < text.length; i += 2) {
    let a = text[i];
    let b = text[i + 1];
    if (!b) {
      b = "X";
    } else if (a === b) {
      b = "X";
      i--;
    }
    pairs.push([a, b]);
  }
  return pairs;
}

function findInMatrix(ch, matrix) {
  for (let r = 0; r < 5; r++) {
    for (let c = 0; c < 5; c++) {
      if (matrix[r][c] === ch) return [r, c];
    }
  }
  return [-1, -1];
}

/* ----------------------- Hill 2x2 ------------------- */
function modInverseSmall(a, m) {
  a = ((a % m) + m) % m;
  for (let x = 1; x < m; x++) {
    if ((a * x) % m === 1) return x;
  }
  return -1;
}

function hillCipherEncrypt(text, keyMatrix) {
  let clean = text.toUpperCase().replace(/[^A-Z]/g, "");
  if (clean.length % 2 !== 0) clean += "X";
  const res = [];

  for (let i = 0; i < clean.length; i += 2) {
    const pair = [clean.charCodeAt(i) - 65, clean.charCodeAt(i + 1) - 65];
    const enc0 =
      (keyMatrix[0][0] * pair[0] + keyMatrix[0][1] * pair[1]) % 26;
    const enc1 =
      (keyMatrix[1][0] * pair[0] + keyMatrix[1][1] * pair[1]) % 26;
    res.push(String.fromCharCode(enc0 + 65));
    res.push(String.fromCharCode(enc1 + 65));
  }
  return res.join("");
}

function hillCipherDecrypt(cipherText, keyMatrix) {
  let clean = cipherText.toUpperCase().replace(/[^A-Z]/g, "");
  const det =
    (keyMatrix[0][0] * keyMatrix[1][1] -
      keyMatrix[0][1] * keyMatrix[1][0] +
      26) %
    26;
  const invDet = modInverseSmall(det, 26);
  if (invDet === -1) return "Key matrix not invertible (mod 26).";

  const invMatrix = [
    [
      (keyMatrix[1][1] * invDet) % 26,
      (-keyMatrix[0][1] * invDet) % 26
    ],
    [
      (-keyMatrix[1][0] * invDet) % 26,
      (keyMatrix[0][0] * invDet) % 26
    ]
  ].map((row) => row.map((x) => ((x % 26) + 26) % 26));

  return hillCipherEncrypt(clean, invMatrix);
}

/* -------------------- Rail Fence -------------------- */
function railFenceEncrypt(text, rails) {
  rails = Math.max(2, rails);
  const railArr = Array.from({ length: rails }, () => []);
  let rail = 0;
  let dir = 1;

  for (const ch of text) {
    railArr[rail].push(ch);
    rail += dir;
    if (rail === 0 || rail === rails - 1) dir *= -1;
  }

  return railArr.flat().join("");
}

function railFenceDecrypt(cipherText, rails) {
  rails = Math.max(2, rails);
  const length = cipherText.length;
  const railArr = Array.from({ length: rails }, () => []);
  const zigzag = new Array(length);
  let rail = 0;
  let dir = 1;

  for (let i = 0; i < length; i++) {
    zigzag[i] = rail;
    railArr[rail].push("");
    rail += dir;
    if (rail === 0 || rail === rails - 1) dir *= -1;
  }

  let idx = 0;
  for (let r = 0; r < rails; r++) {
    for (let c = 0; c < railArr[r].length; c++) {
      railArr[r][c] = cipherText[idx++];
    }
  }

  let res = "";
  const railPos = new Array(rails).fill(0);
  for (let i = 0; i < length; i++) {
    const r = zigzag[i];
    res += railArr[r][railPos[r]++];
  }
  return res;
}

/* --------------- Columnar Transposition ------------- */
function columnarEncrypt(plainText, key) {
  const numCols = key.length;
  if (!numCols) return "Key cannot be empty.";
  const numRows = Math.ceil(plainText.length / numCols);
  const padded = plainText.padEnd(numRows * numCols, "X");

  const grid = [];
  for (let r = 0; r < numRows; r++) {
    grid.push(padded.slice(r * numCols, (r + 1) * numCols).split(""));
  }

  const sortedKey = [...key].map((ch, i) => ({ ch, i })).sort((a, b) =>
    a.ch.localeCompare(b.ch)
  );

  let res = "";
  for (let c = 0; c < numCols; c++) {
    const colIndex = sortedKey[c].i;
    for (let r = 0; r < numRows; r++) {
      res += grid[r][colIndex];
    }
  }
  return res;
}

function columnarDecrypt(cipherText, key) {
  const numCols = key.length;
  if (!numCols) return "Key cannot be empty.";
  const numRows = Math.ceil(cipherText.length / numCols);

  const sortedKey = [...key].map((ch, i) => ({ ch, i })).sort((a, b) =>
    a.ch.localeCompare(b.ch)
  );

  const grid = Array.from({ length: numRows }, () =>
    Array(numCols).fill("")
  );

  let idx = 0;
  for (let c = 0; c < numCols; c++) {
    const colIndex = sortedKey[c].i;
    for (let r = 0; r < numRows; r++) {
      grid[r][colIndex] = cipherText[idx++];
    }
  }

  let res = "";
  for (let r = 0; r < numRows; r++) {
    res += grid[r].join("");
  }
  return res.replace(/X+$/, "");
}

/* ------------------- Monoalphabetic ----------------- */
function monoalphabeticEncrypt(plainText, key) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
  if (key.length !== 26) {
    return "Key must be 26 letters (permutation of A-Z).";
  }

  const upperKey = key.toUpperCase();
  const map = {};
  for (let i = 0; i < 26; i++) {
    map[alphabet[i]] = upperKey[i];
  }

  let res = "";
  for (const ch of plainText.toUpperCase()) {
    res += alphabet.includes(ch) ? map[ch] : ch;
  }
  return res;
}

function monoalphabeticDecrypt(cipherText, key) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
  if (key.length !== 26) {
    return "Key must be 26 letters (permutation of A-Z).";
  }
  const upperKey = key.toUpperCase();
  const map = {};
  for (let i = 0; i < 26; i++) {
    map[upperKey[i]] = alphabet[i];
  }
  let res = "";
  for (const ch of cipherText.toUpperCase()) {
    res += map[ch] || ch;
  }
  return res;
}

/* ------------------- Polyalphabetic ----------------- */
function polyalphabeticEncrypt(plainText, key) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
  const k = key.toUpperCase().replace(/[^A-Z]/g, "");
  if (!k) return "Invalid key for Polyalphabetic.";
  let res = "";
  let j = 0;

  for (const ch of plainText.toUpperCase()) {
    if (!alphabet.includes(ch)) {
      res += ch;
      continue;
    }
    const pi = alphabet.indexOf(ch);
    const ki = alphabet.indexOf(k[j % k.length]);
    const ci = (pi + ki) % 26;
    res += alphabet[ci];
    j++;
  }
  return res;
}

function polyalphabeticDecrypt(cipherText, key) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
  const k = key.toUpperCase().replace(/[^A-Z]/g, "");
  if (!k) return "Invalid key for Polyalphabetic.";
  let res = "";
  let j = 0;

  for (const ch of cipherText.toUpperCase()) {
    if (!alphabet.includes(ch)) {
      res += ch;
      continue;
    }
    const ci = alphabet.indexOf(ch);
    const ki = alphabet.indexOf(k[j % k.length]);
    const pi = (ci - ki + 26) % 26;
    res += alphabet[pi];
    j++;
  }
  return res;
}

/* ---------------------- Autokey --------------------- */
function mod(a, m) {
  return ((a % m) + m) % m;
}

function autokeyEncrypt(plainText, key) {
  let msg = plainText.toUpperCase().replace(/[^A-Z]/g, "");
  let k = key.toUpperCase().replace(/[^A-Z]/g, "");
  if (!k) return "Invalid key for Autokey.";
  let expandedKey = k + msg;
  let res = "";
  for (let i = 0; i < msg.length; i++) {
    const mVal = msg.charCodeAt(i) - 65;
    const kVal = expandedKey.charCodeAt(i) - 65;
    res += String.fromCharCode(((mVal + kVal) % 26) + 65);
  }
  return res;
}

function autokeyDecrypt(cipherText, key) {
  let ct = cipherText.toUpperCase().replace(/[^A-Z]/g, "");
  let k = key.toUpperCase().replace(/[^A-Z]/g, "");
  if (!k) return "Invalid key for Autokey.";
  let expandedKey = k;
  let res = "";
  for (let i = 0; i < ct.length; i++) {
    const cVal = ct.charCodeAt(i) - 65;
    const kVal = expandedKey.charCodeAt(i) - 65;
    const mVal = mod(cVal - kVal, 26);
    const ch = String.fromCharCode(mVal + 65);
    res += ch;
    expandedKey += ch;
  }
  return res;
}

/* ------------------------ ElGamal ------------------- */
// Toy example: encryption over small prime field (Not secure, just demo)
const elgamalPublicKey = { p: 7919, g: 2, h: 4321 };
const elgamalPrivateKey = 1234; // demo only

const ElGamal = {
  encrypt: function (plainNumber, publicKey) {
    const { p, g, h } = publicKey;
    const k = Math.floor(Math.random() * (p - 2)) + 1;
    const c1 = BigInt(g) ** BigInt(k) % BigInt(p);
    const c2 =
      (BigInt(h) ** BigInt(k) * BigInt(plainNumber)) % BigInt(p);
    return { c1: c1.toString(), c2: c2.toString() };
  },
  decrypt: function (cipher, privateKey, p) {
    const c1 = BigInt(cipher.c1);
    const c2 = BigInt(cipher.c2);
    const s = c1 ** BigInt(privateKey) % BigInt(p);
    const invS = bigIntModInverse(s, BigInt(p));
    const m = (c2 * invS) % BigInt(p);
    return m.toString();
  }
};

function bigIntModInverse(a, m) {
  // Extended Euclidean Algorithm (for demo)
  let m0 = m,
    x0 = 0n,
    x1 = 1n;
  if (m === 1n) return 0n;
  while (a > 1n) {
    const q = a / m;
    [a, m] = [m, a % m];
    [x0, x1] = [x1 - q * x0, x0];
  }
  if (x1 < 0n) x1 += m0;
  return x1;
}

/* ---------------------- Buttons --------------------- */
const encryptBtn = document.getElementById("encryptBtn");
const decryptBtn = document.getElementById("decryptBtn");
const clearBtn = document.getElementById("clearBtn");
const inputTextEl = document.getElementById("inputText");
const keyEl = document.getElementById("key");
const resultEl = document.getElementById("result");

encryptBtn.addEventListener("click", () => {
  const text = inputTextEl.value.trim();
  const key = keyEl.value.trim();
  const algo = algoSelect.value;

  if (!text) {
    alert("Please enter text to encrypt.");
    return;
  }

  if (
    ["aes", "des", "vernam", "vigenere", "monoalphabetic",
     "polyalphabetic", "autokey", "playfair", "columnar"].includes(algo) &&
    !key
  ) {
    alert("Please provide a valid key for this algorithm.");
    return;
  }

  let res = "";

  switch (algo) {
    case "caesar":
      res = caesarCipherEncrypt(text, parseInt(key) || 0);
      break;
    case "base64":
      res = base64Encrypt(text);
      break;
    case "aes":
      res = aesEncrypt(text, key);
      break;
    case "des":
      res = desEncrypt(text, key);
      break;
    case "vernam":
      res = vernamEncrypt(text, key);
      break;
    case "vigenere":
      res = vigenereEncrypt(text, key);
      break;
    case "playfair":
      res = playfairEncrypt(text, key);
      break;
    case "hill":
      const hillKey = [
        [3, 3],
        [2, 5]
      ];
      res = hillCipherEncrypt(text, hillKey);
      break;
    case "railfence":
      res = railFenceEncrypt(text, parseInt(key) || 2);
      break;
    case "columnar":
      res = columnarEncrypt(text, key);
      break;
    case "monoalphabetic":
      res = monoalphabeticEncrypt(text, key);
      break;
    case "polyalphabetic":
      res = polyalphabeticEncrypt(text, key);
      break;
    case "autokey":
      res = autokeyEncrypt(text, key);
      break;
    case "elgamal":
      const num = parseInt(text);
      if (isNaN(num)) {
        res = "ElGamal demo: input must be a number.";
      } else {
        const cipher = ElGamal.encrypt(num, elgamalPublicKey);
        res = JSON.stringify(cipher);
      }
      break;
    default:
      res = "Unsupported algorithm.";
  }

  resultEl.value = res;
});

decryptBtn.addEventListener("click", () => {
  const text = inputTextEl.value.trim();
  const key = keyEl.value.trim();
  const algo = algoSelect.value;

  if (!text) {
    alert("Please enter text to decrypt.");
    return;
  }

  if (
    ["aes", "des", "vernam", "vigenere", "monoalphabetic",
     "polyalphabetic", "autokey", "playfair", "columnar"].includes(algo) &&
    !key
  ) {
    alert("Please provide a valid key for this algorithm.");
    return;
  }

  let res = "";

  switch (algo) {
    case "caesar":
      res = caesarCipherDecrypt(text, parseInt(key) || 0);
      break;
    case "base64":
      res = base64Decrypt(text);
      break;
    case "aes":
      res = aesDecrypt(text, key);
      break;
    case "des":
      res = desDecrypt(text, key);
      break;
    case "vernam":
      res = vernamDecrypt(text, key);
      break;
    case "vigenere":
      res = vigenereDecrypt(text, key);
      break;
    case "playfair":
      res = playfairDecrypt(text, key);
      break;
    case "hill":
      const hillKey = [
        [3, 3],
        [2, 5]
      ];
      res = hillCipherDecrypt(text, hillKey);
      break;
    case "railfence":
      res = railFenceDecrypt(text, parseInt(key) || 2);
      break;
    case "columnar":
      res = columnarDecrypt(text, key);
      break;
    case "monoalphabetic":
      res = monoalphabeticDecrypt(text, key);
      break;
    case "polyalphabetic":
      res = polyalphabeticDecrypt(text, key);
      break;
    case "autokey":
      res = autokeyDecrypt(text, key);
      break;
    case "elgamal":
      try {
        const obj = JSON.parse(text);
        res = ElGamal.decrypt(obj, elgamalPrivateKey, elgamalPublicKey.p);
      } catch (e) {
        res = "Invalid ElGamal cipher JSON.";
      }
      break;
    default:
      res = "Unsupported algorithm.";
  }

  resultEl.value = res;
});

clearBtn.addEventListener("click", () => {
  inputTextEl.value = "";
  keyEl.value = "";
  resultEl.value = "";
});
