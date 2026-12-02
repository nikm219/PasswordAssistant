"use strict";

// Набор слов для генерации парольных фраз
const WORD_LIST = [
  "бамбук", "ветер", "гавань", "дельфин", "ёж", "жаворонок", "зебра",
  "ирис", "камень", "лилия", "море", "нарцисс", "облако", "парус",
  "радуга", "сосна", "туман", "улитка", "фрегат", "холм", "цапля",
  "чайка", "шмель", "щука", "эхо", "юнга", "якорь",
  "алый", "белый", "весенний", "горный", "далёкий", "жёлтый",
  "зелёный", "искристый", "лёгкий", "морской", "нежный", "огненный",
  "полярный", "рассветный", "северный", "тихий", "утренний", "хрустальный",
  "бежит", "звенит", "летит", "мечтает", "поёт", "сверкает", "шепчет"
];

const SPECIAL_CHARS = "!@#$%^&*()-_=+[]{};:,.?/";
const SIMILAR_CHARS = new Set("Il1O0o|`'\"");

// Возвращает случайное целое число от 0 до max - 1 через криптографический генератор браузера
function getRandomNumber(max) {
  if (max <= 0) throw new Error("Некорректный диапазон");
  const limit = Math.floor(0xFFFFFFFF / max) * max;
  const buffer = new Uint32Array(1);
  let num;
  do {
    crypto.getRandomValues(buffer);
    num = buffer[0];
  } while (num >= limit);
  return num % max;
}

// Достаёт один случайный элемент из массива или строки
function getRandomItem(list) {
  return list[getRandomNumber(list.length)];
}

// Перемешивает элементы массива в случайном порядке (алгоритм Фишера — Йетса)
function mixArray(items) {
  for (let i = items.length - 1; i > 0; i--) {
    const j = getRandomNumber(i + 1);
    const temp = items[i];
    items[i] = items[j];
    items[j] = temp;
  }
  return items;
}

// Собирает наборы символов в зависимости от включённых галочек
function getCharSets(options) {
  let sets = [];
  if (options.upper)   sets.push("ABCDEFGHIJKLMNOPQRSTUVWXYZ");
  if (options.lower)   sets.push("abcdefghijklmnopqrstuvwxyz");
  if (options.digits)  sets.push("0123456789");
  if (options.symbols) sets.push(SPECIAL_CHARS);

  if (options.noAmbig) {
    sets = sets
      .map(set => [...set].filter(char => !SIMILAR_CHARS.has(char)).join(""))
      .filter(set => set.length > 0);
  }

  if (!sets.length) {
    throw new Error("Выберите хотя бы один тип символов");
  }
  return sets;
}

// Генерирует случайный пароль заданной длины с гарантией наличия каждого выбранного типа символов
function createPassword(length, options) {
  if (length < 8 || length > 256) {
    throw new Error("Длина должна быть от 8 до 256");
  }
  const sets = getCharSets(options);
  const allChars = sets.join("");

  // Берём по одному символу из каждого включённого набора
  const result = sets.map(set => getRandomItem(set));

  // Остальную длину добиваем случайными символами из общей кучи
  while (result.length < length) {
    result.push(getRandomItem(allChars));
  }

  return mixArray(result).join("");
}

// Составляет запоминающуюся фразу из нескольких слов, опционально добавляя заглавные буквы, число и символ
function createPassphrase(wordCount, options) {
  if (wordCount < 3 || wordCount > 12) {
    throw new Error("Число слов от 3 до 12");
  }
  let words = [];
  for (let i = 0; i < wordCount; i++) {
    words.push(getRandomItem(WORD_LIST));
  }

  if (options.cap) {
    words = words.map(word => word.charAt(0).toUpperCase() + word.slice(1));
  }

  let phrase = words.join("-");
  if (options.num) phrase += "-" + (getRandomNumber(9000) + 1000);
  if (options.sym) phrase += getRandomItem("!@#$%^&*?");

  return phrase;
}

// Примерно оценивает энтропию пароля в битах с учётом длины, разнообразия символов и простых шаблонов
const SIMPLE_PATTERNS = [/^[a-z]+$/, /^\d+$/, /^[a-z]+\d+$/, /^\d+[a-z]+$/];

function calcEntropy(password) {
  if (!password) return 0;

  const hasLower  = /[a-z]/.test(password);
  const hasUpper  = /[A-Z]/.test(password);
  const hasDigit  = /\d/.test(password);
  const hasSymbol = /[^A-Za-z0-9]/.test(password);

  let poolSize = 0;
  if (hasLower)  poolSize += 26;
  if (hasUpper)  poolSize += 26;
  if (hasDigit)  poolSize += 10;
  if (hasSymbol) poolSize += SPECIAL_CHARS.length;
  poolSize = Math.max(poolSize, 1);

  const baseEntropy = password.length * Math.log2(poolSize);

  // Штраф за повторяющиеся символы
  const uniqueRatio = new Set(password).size / password.length;
  const repeatPenalty = uniqueRatio > 0.7 ? 1 : uniqueRatio + 0.3;

  // Штраф за предсказуемые комбинации и клавиатурные последовательности
  let patternPenalty = 1;
  for (const regex of SIMPLE_PATTERNS) {
    if (regex.test(password)) {
      patternPenalty = 0.5;
      break;
    }
  }

  const lowerPwd = password.toLowerCase();
  const sequences = ["abcdefghijklmnopqrstuvwxyz", "0123456789", "qwertyuiop"];
  for (const seq of sequences) {
    for (let i = 0; i <= seq.length - 3; i++) {
      if (lowerPwd.includes(seq.slice(i, i + 3))) {
        patternPenalty *= 0.7;
        break;
      }
    }
  }

  return Math.max(baseEntropy * repeatPenalty * patternPenalty, 0);
}

// Переводит значение энтропии в текстовую оценку, цвет индикатора и процент заполнения шкалы
function getStrengthInfo(bits) {
  if (bits < 28)  return { label: "Очень слабый",   color: "#b83a3a", percent: 12 };
  if (bits < 40)  return { label: "Слабый",         color: "#c47a2a", percent: 28 };
  if (bits < 60)  return { label: "Средний",        color: "#b09a20", percent: 52 };
  if (bits < 80)  return { label: "Надёжный",       color: "#2e7d32", percent: 72 };
  if (bits < 100) return { label: "Очень надёжный", color: "#1e6e28", percent: 88 };
  return { label: "Отличный", color: "#155724", percent: 100 };
}

// Считает примерное время полного перебора при скорости 10 миллиардов попыток в секунду
function formatCrackTime(bits) {
  const combinations = Math.pow(2, bits);
  const seconds = combinations / 1e10;

  if (!isFinite(seconds) || seconds > 1e18) return "практически вечность";
  if (seconds < 60) return Math.round(seconds) + " сек";

  const timeUnits = [
    [60, "мин"],
    [60, "ч"],
    [24, "дн"],
    [365, "лет"],
    [1000, "веков"]
  ];

  let value = seconds;
  let unitName = "сек";
  for (const [divisor, name] of timeUnits) {
    value /= divisor;
    unitName = name;
    if (value < divisor) break;
  }

  if (value > 1e9) return "практически вечность";
  return value.toFixed(1) + " " + unitName;
}

/* ================= Работа с интерфейсом ================= */

// Синхронизирует ползунок и числовое поле выбора длины пароля
const lenRange = document.getElementById("lenRange");
const lenNum   = document.getElementById("lenNum");
const lenOut   = document.getElementById("lenOut");

function updateLength(rawValue) {
  const cleanValue = Math.max(8, Math.min(64, parseInt(rawValue, 10) || 20));
  lenRange.value = cleanValue;
  lenNum.value = cleanValue;
  lenOut.textContent = cleanValue;
}

lenRange.addEventListener("input", e => updateLength(e.target.value));
lenNum.addEventListener("input",   e => updateLength(e.target.value));

// Обработка кнопок генерации и копирования обычного пароля
const genOut  = document.getElementById("genOut");
const genNote = document.getElementById("genNote");

document.getElementById("btnGen").addEventListener("click", function () {
  try {
    const password = createPassword(parseInt(lenRange.value, 10), {
      upper:   document.getElementById("optUpper").checked,
      lower:   document.getElementById("optLower").checked,
      digits:  document.getElementById("optDigits").checked,
      symbols: document.getElementById("optSymbols").checked,
      noAmbig: document.getElementById("optNoAmbig").checked
    });

    genOut.textContent = password;
    const bits = calcEntropy(password);
    const info = getStrengthInfo(bits);
    genNote.textContent = "Энтропия ~" + bits.toFixed(1) + " бит · " +
                          info.label + " · перебор: " + formatCrackTime(bits);
  } catch (err) {
    genOut.textContent = "Ошибка: " + err.message;
    genNote.textContent = "";
  }
});

document.getElementById("btnCopyGen").addEventListener("click", async function () {
  const text = genOut.textContent.trim();
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
    genNote.textContent = "Скопировано.";
  } catch {
    genNote.textContent = "Выделите пароль вручную.";
  }
});

// Обработка ползунка и кнопок для парольной фразы
const wordRange = document.getElementById("wordRange");
const wordOut   = document.getElementById("wordOut");
wordRange.addEventListener("input", e => { wordOut.textContent = e.target.value; });

const phraseOut  = document.getElementById("phraseOut");
const phraseNote = document.getElementById("phraseNote");

document.getElementById("btnPhrase").addEventListener("click", function () {
  try {
    const count = parseInt(wordRange.value, 10);
    const phrase = createPassphrase(count, {
      cap: document.getElementById("optCap").checked,
      num: document.getElementById("optNum").checked,
      sym: document.getElementById("optSym").checked
    });

    phraseOut.textContent = phrase;
    const bits = count * Math.log2(WORD_LIST.length);
    const info = getStrengthInfo(bits);
    phraseNote.textContent = "Энтропия ~" + bits.toFixed(1) + " бит (" +
      count + " слов из " + WORD_LIST.length + ") · " + info.label +
      " · перебор: " + formatCrackTime(bits);
  } catch (err) {
    phraseOut.textContent = "Ошибка: " + err.message;
    phraseNote.textContent = "";
  }
});

document.getElementById("btnCopyPhrase").addEventListener("click", async function () {
  const text = phraseOut.textContent.trim();
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
    phraseNote.textContent = "Скопировано.";
  } catch {
    phraseNote.textContent = "Выделите фразу вручную.";
  }
});

// Выводит список слов из словаря в раскрывающийся блок на странице
document.getElementById("dictCount").textContent = WORD_LIST.length;
const dictList = document.getElementById("dictList");
WORD_LIST.forEach(function (word) {
  const tag = document.createElement("span");
  tag.textContent = word;
  dictList.appendChild(tag);
});

// Логика проверки введённого пользователем пароля
const checkInput  = document.getElementById("checkInput");
const btnShow     = document.getElementById("btnShow");
const meterFill   = document.getElementById("meterFill");
const statusText  = document.getElementById("statusText");
const entropyNote = document.getElementById("entropyNote");
const checksList  = document.getElementById("checksList");
const tipsList    = document.getElementById("tipsList");

// Переключает видимость символов в поле проверки пароля
btnShow.addEventListener("click", function () {
  const isHidden = checkInput.type === "password";
  checkInput.type = isHidden ? "text" : "password";
  btnShow.textContent = isHidden ? "Скрыть" : "Показать";
});

// Отрисовывает список выполненных и невыполненных критериев надёжности
function showCriteria(password) {
  const rules = [
    [password.length >= 12, "Длина 12+"],
    [/[a-z]/.test(password), "Строчные"],
    [/[A-Z]/.test(password), "Заглавные"],
    [/\d/.test(password), "Цифры"],
    [/[^A-Za-z0-9]/.test(password), "Символы"],
    [new Set(password).size >= password.length * 0.6, "Мало повторов"]
  ];

  checksList.innerHTML = "";
  rules.forEach(function ([passed, title]) {
    const li = document.createElement("li");
    li.className = passed ? "yes" : "no";
    li.textContent = (passed ? "✓ " : "✗ ") + title;
    checksList.appendChild(li);
  });
}

// Формирует список советов, как улучшить текущий пароль
function showAdvice(password) {
  const advice = [];
  if (password.length < 12) advice.push("Увеличьте длину до 12+ символов.");
  if (!/[A-Z]/.test(password)) advice.push("Добавьте заглавные буквы.");
  if (!/\d/.test(password)) advice.push("Добавьте цифры.");
  if (!/[^A-Za-z0-9]/.test(password)) advice.push("Добавьте спецсимволы.");
  if (new Set(password).size < password.length * 0.6) advice.push("Слишком много повторов.");

  tipsList.innerHTML = "";
  if (!password) return;

  if (!advice.length) {
    const li = document.createElement("li");
    li.textContent = "Соответствует базовым рекомендациям.";
    tipsList.appendChild(li);
    return;
  }

  advice.forEach(function (text) {
    const li = document.createElement("li");
    li.textContent = text;
    tipsList.appendChild(li);
  });
}

// Запускает пересчёт надёжности при каждом вводе символа
checkInput.addEventListener("input", function () {
  const password = checkInput.value;
  if (!password) {
    meterFill.style.width = "0";
    meterFill.style.background = "#aab";
    statusText.textContent = "—";
    statusText.style.color = "#445";
    entropyNote.textContent = "";
    checksList.innerHTML = "";
    tipsList.innerHTML = "";
    return;
  }

  const bits = calcEntropy(password);
  const info = getStrengthInfo(bits);
  meterFill.style.width = info.percent + "%";
  meterFill.style.background = info.color;
  statusText.textContent = info.label;
  statusText.style.color = info.color;
  entropyNote.textContent = "Энтропия ~" + bits.toFixed(1) + " бит · перебор (10¹⁰/с): " + formatCrackTime(bits);

  showCriteria(password);
  showAdvice(password);
});
