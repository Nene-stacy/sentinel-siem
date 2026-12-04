/**
 * Light or dark, remembered between visits.
 *
 * The choice is applied by setting data-theme on <html>, which the
 * stylesheet keys off. It is applied in index.html before React runs, so
 * the page never shows one theme and then switches.
 */

export type Theme = "dark" | "light";

const STORAGE_KEY = "seer-theme";

export function storedTheme(): Theme | null {
  try {
    const value = localStorage.getItem(STORAGE_KEY);
    return value === "dark" || value === "light" ? value : null;
  } catch {
    // Private browsing and some locked-down setups refuse localStorage.
    // Losing the preference is acceptable; crashing is not.
    return null;
  }
}

export function systemTheme(): Theme {
  return window.matchMedia?.("(prefers-color-scheme: light)").matches
    ? "light"
    : "dark";
}

export function currentTheme(): Theme {
  return storedTheme() ?? systemTheme();
}

// The page background of each theme, repeated from index.css because the
// browser chrome on phones is coloured by a meta tag, not by CSS.
const CHROME_COLOUR: Record<Theme, string> = {
  dark: "#0d1219",
  light: "#f0f1f3",
};

export function applyTheme(theme: Theme): void {
  document.documentElement.dataset.theme = theme;
  document
    .querySelector('meta[name="theme-color"]')
    ?.setAttribute("content", CHROME_COLOUR[theme]);

  try {
    localStorage.setItem(STORAGE_KEY, theme);
  } catch {
    // See above: the theme still applies for this visit.
  }
}

/**
 * Print in light, whatever the screen is showing.
 *
 * A dark report costs a cartridge and reads badly on paper. Rather than
 * keeping a second copy of every colour in a print stylesheet, which
 * would drift the moment the palette changes, the page is put into the
 * light theme for the duration of the print and put back afterwards.
 * Both events fire for Ctrl+P as well as for a print button.
 */
export function printInLightTheme(): () => void {
  const toLight = () => {
    document.documentElement.dataset.theme = "light";
  };

  const back = () => {
    document.documentElement.dataset.theme = currentTheme();
  };

  window.addEventListener("beforeprint", toLight);
  window.addEventListener("afterprint", back);

  return () => {
    window.removeEventListener("beforeprint", toLight);
    window.removeEventListener("afterprint", back);
  };
}
