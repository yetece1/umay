// Presentation of `password_strength` results: the estimator returns stable
// codes and a guess count; the words come from the catalogues.
import type { Strength } from "./api";
import { translate, type Lang, type MessageKey } from "./i18n";

/** Guesses per second assumed for the crack time: an offline attack on a slow hash. */
export const GUESSES_PER_SECOND_LOG10 = 4;

const MINUTE = 60;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;
const YEAR = 365.25 * DAY;
const MONTH = YEAR / 12;
/** More years than this is shown as "centuries". */
const MAX_YEARS = 100;

type Unit = "seconds" | "minutes" | "hours" | "days" | "months" | "years";

const UNITS: readonly (readonly [Unit, number])[] = [
  ["years", YEAR],
  ["months", MONTH],
  ["days", DAY],
  ["hours", HOUR],
  ["minutes", MINUTE],
  ["seconds", 1],
];

/**
 * The time an offline attacker needs at 10^4 guesses per second, in coarse
 * words: `10^guessesLog10 / 10^4` seconds.
 */
export function crackTime(guessesLog10: number, lang: Lang): string {
  // NaN (never sent) is shown as the weakest bucket, not the strongest.
  if (Number.isNaN(guessesLog10)) {
    return translate(lang, "strength.time.instant");
  }
  const secsLog10 = guessesLog10 - GUESSES_PER_SECOND_LOG10;
  // Compared in log10: a huge guess count does not overflow to Infinity first.
  if (secsLog10 > Math.log10(MAX_YEARS * YEAR)) {
    return translate(lang, "strength.time.centuries");
  }
  const secs = 10 ** secsLog10;
  if (secs < 1) {
    return translate(lang, "strength.time.instant");
  }
  for (const [unit, size] of UNITS) {
    if (secs >= size) {
      const count = Math.max(1, Math.floor(secs / size));
      const key: MessageKey =
        count === 1 ? `strength.time.${unit}.one` : `strength.time.${unit}.other`;
      return translate(lang, key, { count: new Intl.NumberFormat(lang).format(count) });
    }
  }
  return translate(lang, "strength.time.instant");
}

const WARNINGS = new Set<string>([
  "StraightRowsOfKeysAreEasyToGuess",
  "ShortKeyboardPatternsAreEasyToGuess",
  "RepeatsLikeAaaAreEasyToGuess",
  "RepeatsLikeAbcAbcAreOnlySlightlyHarderToGuess",
  "ThisIsATop10Password",
  "ThisIsATop100Password",
  "ThisIsACommonPassword",
  "ThisIsSimilarToACommonlyUsedPassword",
  "SequencesLikeAbcAreEasyToGuess",
  "RecentYearsAreEasyToGuess",
  "AWordByItselfIsEasyToGuess",
  "DatesAreOftenEasyToGuess",
  "NamesAndSurnamesByThemselvesAreEasyToGuess",
  "CommonNamesAndSurnamesAreEasyToGuess",
]);

const SUGGESTIONS = new Set<string>([
  "UseAFewWordsAvoidCommonPhrases",
  "NoNeedForSymbolsDigitsOrUppercaseLetters",
  "AddAnotherWordOrTwo",
  "CapitalizationDoesntHelpVeryMuch",
  "AllUppercaseIsAlmostAsEasyToGuessAsAllLowercase",
  "ReversedWordsArentMuchHarderToGuess",
  "PredictableSubstitutionsDontHelpVeryMuch",
  "UseALongerKeyboardPatternWithMoreTurns",
  "AvoidRepeatedWordsAndCharacters",
  "AvoidSequences",
  "AvoidRecentYears",
  "AvoidYearsThatAreAssociatedWithYou",
  "AvoidDatesAndYearsThatAreAssociatedWithYou",
]);

/** The warning line's key, or `null` when there is no warning. */
export function warningKey(code: string | null): MessageKey | null {
  if (code === null) {
    return null;
  }
  // The set guards the template: a code the catalogue lacks gets the generic line.
  return WARNINGS.has(code) ? (`strength.warning.${code}` as MessageKey) : "strength.warning.other";
}

/** The keys of the known suggestions; unknown codes are left out. */
export function suggestionKeys(codes: string[]): MessageKey[] {
  return codes
    .filter((c) => SUGGESTIONS.has(c))
    .map((c) => `strength.suggestion.${c}` as MessageKey);
}

export const SCORE_KEYS: readonly MessageKey[] = [
  "strength.score.0",
  "strength.score.1",
  "strength.score.2",
  "strength.score.3",
  "strength.score.4",
];

/** The score clamped to 0–4. */
export function scoreStep(s: Strength): 0 | 1 | 2 | 3 | 4 {
  const n = Math.trunc(s.score);
  return n <= 0 ? 0 : n >= 4 ? 4 : (n as 1 | 2 | 3);
}

/** Longest password the Rust side rates, in bytes. */
export const MAX_STRENGTH_BYTES = 65_536;
/** Most hints, and the longest hint in bytes, the Rust side takes. */
export const MAX_HINTS = 4;
export const MAX_HINT_BYTES = 256;

export function utf8Length(s: string): number {
  return new TextEncoder().encode(s).length;
}

/** The hints the Rust side accepts: non-blank, short enough, at most four. */
export function usableHints(hints: readonly string[]): string[] {
  return hints
    .map((h) => h.trim())
    .filter((h) => h !== "" && utf8Length(h) <= MAX_HINT_BYTES)
    .slice(0, MAX_HINTS);
}
