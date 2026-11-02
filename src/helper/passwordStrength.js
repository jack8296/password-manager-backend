// Strength meter
export function getPasswordStrength(password) {
  let score = 0;
  if (!password) return { score: 0, label: "Weak" };

  if (password.length >= 8) score++;
  if (password.length >= 12) score++;
  if (password.length >= 16) score++;
  if (/[A-Z]/.test(password)) score++;
  if (/[a-z]/.test(password)) score++;
  if (/[0-9]/.test(password)) score++;
  if (/[^A-Za-z0-9]/.test(password)) score++;

  if (score > 5) score = 5;
  const labels = ["WEAK", "FAIR", "GOOD", "STRONG", "VERY STRONG"];
  return { score, label: labels[score - 1] || "WEAK" };
}
