/**
 * Form validation utilities for SHADOW frontend.
 */

/**
 * Validate email format.
 */
export function validateEmail(email) {
  if (!email) return 'Email is required';
  const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  if (!emailRegex.test(email)) return 'Please enter a valid email address';
  return null;
}

/**
 * Validate password strength.
 */
export function validatePassword(password) {
  if (!password) return 'Password is required';
  if (password.length < 8) return 'Password must be at least 8 characters';
  if (password.length > 128) return 'Password must not exceed 128 characters';
  return null;
}

/**
 * Validate username.
 */
export function validateUsername(username) {
  if (!username) return 'Username is required';
  if (username.length < 3) return 'Username must be at least 3 characters';
  if (username.length > 50) return 'Username must not exceed 50 characters';
  return null;
}

/**
 * Validate login form.
 */
export function validateLoginForm(formData) {
  const errors = {};
  const emailError = validateEmail(formData.email);
  if (emailError) errors.email = emailError;
  const passwordError = validatePassword(formData.password);
  if (passwordError) errors.password = passwordError;
  return errors;
}

/**
 * Validate registration form.
 */
export function validateRegisterForm(formData) {
  const errors = {};
  const usernameError = validateUsername(formData.username);
  if (usernameError) errors.username = usernameError;
  const emailError = validateEmail(formData.email);
  if (emailError) errors.email = emailError;
  const passwordError = validatePassword(formData.password);
  if (passwordError) errors.password = passwordError;
  return errors;
}
