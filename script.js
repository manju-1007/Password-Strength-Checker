/**
 * Password Strength Checker — Client-Side Evaluation Engine
 * Security Notice:
 * - All checks execute strictly in memory inside the browser.
 * - Passwords are never transmitted, logged, or stored in localStorage/sessionStorage.
 * - Scores represent an estimate of password strength.
 */

(() => {
  "use strict";

  // DOM Elements
  const passwordInput = document.getElementById("password-input");
  const toggleVisibilityBtn = document.getElementById("toggle-visibility-btn");
  const eyeOpenIcon = document.getElementById("eye-open-icon");
  const eyeClosedIcon = document.getElementById("eye-closed-icon");
  const clearBtn = document.getElementById("clear-btn");
  const charCountEl = document.getElementById("char-count");
  const strengthBadgeEl = document.getElementById("strength-badge");
  const scoreValueEl = document.getElementById("score-value");
  const progressTrackEl = document.getElementById("progress-track");
  const progressBarEl = document.getElementById("progress-bar");
  const suggestionsListEl = document.getElementById("suggestions-list");
  const checklistItems = document.querySelectorAll(".checklist-item");

  // Common weak password patterns (checked locally)
  const COMMON_WEAK_WORDS = [
    "password",
    "123456",
    "12345678",
    "qwerty",
    "abc123",
    "letmein",
    "admin",
    "welcome",
    "monkey",
    "iloveyou",
    "passw0rd"
  ];

  const STRENGTH_LEVELS = [
    { min: 0, max: 24, label: "Very Weak", className: "very-weak" },
    { min: 25, max: 49, label: "Weak", className: "weak" },
    { min: 50, max: 74, label: "Medium", className: "medium" },
    { min: 75, max: 89, label: "Strong", className: "strong" },
    { min: 90, max: 100, label: "Very Strong", className: "very-strong" }
  ];

  /**
   * Checks whether a password contains sequential characters (e.g., 1234, abcd).
   * @param {string} value
   * @returns {boolean}
   */
  function hasSequentialCharacters(value) {
    const lower = value.toLowerCase();
    let ascendingRun = 1;
    let descendingRun = 1;

    for (let i = 1; i < lower.length; i += 1) {
      const prevCode = lower.charCodeAt(i - 1);
      const currCode = lower.charCodeAt(i);
      const isAlphaNum =
        (currCode >= 48 && currCode <= 57) || (currCode >= 97 && currCode <= 122);

      if (isAlphaNum && currCode - prevCode === 1) {
        ascendingRun += 1;
        descendingRun = 1;
      } else if (isAlphaNum && prevCode - currCode === 1) {
        descendingRun += 1;
        ascendingRun = 1;
      } else {
        ascendingRun = 1;
        descendingRun = 1;
      }

      if (ascendingRun >= 4 || descendingRun >= 4) {
        return true;
      }
    }
    return false;
  }

  /**
   * Evaluates password rules, calculates a 0–100 score, and builds suggestions.
   * @param {string} password
   */
  function evaluatePassword(password) {
    const rules = {
      length: password.length >= 8,
      uppercase: /[A-Z]/.test(password),
      lowercase: /[a-z]/.test(password),
      number: /[0-9]/.test(password),
      special: /[^A-Za-z0-9\s]/.test(password)
    };

    if (password.length === 0) {
      return {
        isEmpty: true,
        score: 0,
        level: { label: "Waiting for input", className: "empty" },
        rules,
        suggestions: [
          {
            text: "Start typing a password to receive tailored security suggestions.",
            type: "neutral"
          }
        ]
      };
    }

    let score = 0;

    // 1. Length contribution (up to 40 points)
    if (password.length >= 16) {
      score += 40;
    } else if (password.length >= 12) {
      score += 32;
    } else if (password.length >= 8) {
      score += 22;
    } else {
      score += Math.min(16, password.length * 2);
    }

    // 2. Character-class diversity (up to 51 points)
    if (rules.uppercase) score += 12;
    if (rules.lowercase) score += 12;
    if (rules.number) score += 12;
    if (rules.special) score += 15;

    // 3. Extra entropy bonus for unique characters & multiple classes (up to 9 points)
    const uniqueRatio = new Set(password).size / password.length;
    const metCategories = [rules.uppercase, rules.lowercase, rules.number, rules.special].filter(Boolean).length;

    if (metCategories === 4 && password.length >= 12) {
      score += 5;
    }
    if (uniqueRatio >= 0.75 && password.length >= 10) {
      score += 4;
    }

    // 4. Pattern penalties
    const suggestions = [];
    const lowerPassword = password.toLowerCase();

    const matchedCommonWord = COMMON_WEAK_WORDS.find((word) => lowerPassword.includes(word));
    if (matchedCommonWord) {
      score -= 22;
      suggestions.push({
        text: "Avoid common dictionary words or breached patterns (such as 'password', 'qwerty', or '123456').",
        type: "warning"
      });
    }

    if (/(.)\1{2,}/.test(password)) {
      score -= 12;
      suggestions.push({
        text: "Avoid repeating the same character three or more times in a row.",
        type: "warning"
      });
    }

    if (hasSequentialCharacters(password)) {
      score -= 12;
      suggestions.push({
        text: "Avoid predictable sequences like '1234' or 'abcd'.",
        type: "warning"
      });
    }

    // Clamp final score between 0 and 100
    score = Math.max(0, Math.min(100, Math.round(score)));

    // Determine strength tier
    const level =
      STRENGTH_LEVELS.find((tier) => score >= tier.min && score <= tier.max) ||
      STRENGTH_LEVELS[0];

    // Actionable suggestions for unmet requirements
    if (!rules.length) {
      suggestions.push({
        text: "Use at least 8 characters—12 or more characters significantly improves resistance to brute-force attacks.",
        type: "default"
      });
    } else if (password.length < 12) {
      suggestions.push({
        text: "Consider extending your password to 12+ characters for stronger protection.",
        type: "default"
      });
    }

    if (!rules.uppercase) {
      suggestions.push({
        text: "Add at least one uppercase letter (A–Z).",
        type: "default"
      });
    }

    if (!rules.lowercase) {
      suggestions.push({
        text: "Add at least one lowercase letter (a–z).",
        type: "default"
      });
    }

    if (!rules.number) {
      suggestions.push({
        text: "Include at least one number (0–9).",
        type: "default"
      });
    }

    if (!rules.special) {
      suggestions.push({
        text: "Include a special character (e.g., !, @, #, $, %, &) to increase complexity.",
        type: "default"
      });
    }

    if (suggestions.length === 0) {
      suggestions.push({
        text: "Great job! Your password meets all complexity rules. Avoid reusing it across different websites.",
        type: "success"
      });
    }

    return {
      isEmpty: false,
      score,
      level,
      rules,
      suggestions
    };
  }

  /**
   * Renders the evaluation result into the UI without exposing the raw password.
   * @param {string} password
   */
  function updateUI(password) {
    const result = evaluatePassword(password);
    const len = password.length;

    // Character count & clear button state
    charCountEl.textContent = `${len} ${len === 1 ? "character" : "characters"}`;
    clearBtn.disabled = len === 0;

    // Score & progress bar
    scoreValueEl.textContent = String(result.score);
    progressTrackEl.setAttribute("aria-valuenow", String(result.score));
    progressBarEl.style.width = `${result.score}%`;
    progressBarEl.className = "progress-bar";
    if (!result.isEmpty) {
      progressBarEl.classList.add(`progress-bar--${result.level.className}`);
    }

    // Strength level badge
    strengthBadgeEl.textContent = result.level.label;
    strengthBadgeEl.className = `strength-badge strength-badge--${result.level.className}`;

    // Validation checklist
    checklistItems.forEach((item) => {
      const ruleKey = item.getAttribute("data-rule");
      const isMet = Boolean(result.rules[ruleKey]);
      item.classList.toggle("is-valid", isMet);
    });

    // Suggestions list
    suggestionsListEl.innerHTML = "";
    result.suggestions.forEach((suggestion) => {
      const li = document.createElement("li");
      li.className = "suggestion-item";
      if (suggestion.type === "warning") {
        li.classList.add("suggestion-item--warning");
      } else if (suggestion.type === "success") {
        li.classList.add("suggestion-item--success");
      } else if (suggestion.type === "neutral") {
        li.classList.add("suggestion-item--neutral");
      }
      li.textContent = suggestion.text;
      suggestionsListEl.appendChild(li);
    });
  }

  // Real-time password evaluation
  passwordInput.addEventListener("input", () => {
    updateUI(passwordInput.value);
  });

  // Show / Hide password toggle
  toggleVisibilityBtn.addEventListener("click", () => {
    const isCurrentlyHidden = passwordInput.type === "password";
    passwordInput.type = isCurrentlyHidden ? "text" : "password";

    toggleVisibilityBtn.setAttribute("aria-pressed", String(isCurrentlyHidden));
    toggleVisibilityBtn.setAttribute(
      "aria-label",
      isCurrentlyHidden ? "Hide password" : "Show password"
    );

    eyeOpenIcon.classList.toggle("hidden", isCurrentlyHidden);
    eyeClosedIcon.classList.toggle("hidden", !isCurrentlyHidden);
  });

  // Clear password button
  clearBtn.addEventListener("click", () => {
    passwordInput.value = "";
    if (passwordInput.type === "text") {
      passwordInput.type = "password";
      toggleVisibilityBtn.setAttribute("aria-pressed", "false");
      toggleVisibilityBtn.setAttribute("aria-label", "Show password");
      eyeOpenIcon.classList.remove("hidden");
      eyeClosedIcon.classList.add("hidden");
    }
    updateUI("");
    passwordInput.focus();
  });

  // Initialize default UI state
  updateUI("");
})();
