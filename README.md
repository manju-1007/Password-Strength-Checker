# Password Strength Checker

A responsive, cybersecurity-themed web application built with **HTML5**, **CSS3**, and **JavaScript** that evaluates password strength in real time and provides actionable security recommendations.

## Project Structure

```text
Password-Strength-Checker/
├── index.html   # Semantic HTML5 structure, input controls, checklist, and security notice
├── style.css    # Dark navy glassmorphism UI, purple/blue gradients, animations, and responsive layout
├── script.js    # Real-time local password validation, 0–100 scoring engine, and UI state updates
└── README.md    # Documentation, VS Code setup guide, security model, and sample test cases
```

## Features

- **Real-Time Strength Analysis**: Evaluates passwords on every keystroke with a `0–100` score and animated progress bar.
- **Five Strength Levels**: `Very Weak`, `Weak`, `Medium`, `Strong`, and `Very Strong`.
- **Interactive Validation Checklist**: Live green checkmarks for minimum 8-character length, uppercase letters, lowercase letters, numbers, and special characters.
- **Smart Recommendations**: Detects missing character classes, short lengths, repeated characters, sequential patterns (`1234`, `abcd`), and common weak passwords.
- **Show / Hide & Clear Controls**: Toggle password masking or reset the input and score in one click.
- **Responsive Glassmorphism Design**: Dark navy background, purple/blue gradient accents, and mobile/tablet/desktop support.

## Security & Privacy

- **100% Client-Side**: All checks run locally in your browser; no network requests are ever made.
- **Zero Storage or Logging**: Passwords are never saved to `localStorage`, `sessionStorage`, or cookies, and are never logged to the console.
- **Strength Estimate**: The score is an educational estimate of password complexity—always use unique passwords and a trusted password manager.

## How to Run in VS Code

1. **Extract** the `Password-Strength-Checker` folder and open it in **Visual Studio Code** (`File` → `Open Folder...`).
2. *(Optional, recommended)* Install the **Live Server** extension (`ritwickdey.LiveServer`) from the VS Code Extensions marketplace.
3. Right-click `index.html` in the Explorer sidebar and select **Open with Live Server** (or simply double-click `index.html` to open it directly in your browser).
4. Start typing in the password field to test real-time validation.

## Sample Test Cases

| Sample Input | Expected Strength Level | Approximate Score | Why |
| :--- | :--- | :--- | :--- |
| `12345` | **Very Weak** | 0–24 / 100 | Too short, numbers only, sequential digits |
| `password` | **Very Weak** | 0–24 / 100 | Common dictionary password, lowercase only |
| `hello123` | **Weak** | 25–49 / 100 | Missing uppercase & special characters, sequential `123` |
| `MySecure99` | **Medium** | 50–74 / 100 | Meets length, upper, lower, and number, but lacks special characters |
| `BlueSky!2026` | **Strong** | 75–89 / 100 | 12 characters with all 4 character classes |
| `V9#kL2$mP8@qR5!w` | **Very Strong** | 90–100 / 100 | 16 characters, high uniqueness, all 4 character classes |
