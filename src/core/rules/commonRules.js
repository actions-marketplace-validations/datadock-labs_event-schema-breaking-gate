const PII_FIELD_PATTERNS = Object.freeze([
  'ssn',
  'social_security',
  'social_security_number',
  'password',
  'passwd',
  'pwd',
  'iban',
  'credit_card',
  'credit_card_number',
  'card_number',
  'cc_number',
  'cvv',
  'cvc',
  'pan',
  'secret',
  'client_secret',
  'api_key',
  'private_key',
  'access_token',
  'refresh_token',
  'id_token',
  'auth_token',
  'token',
  'passport',
  'passport_number',
  'tax_id',
  'national_id',
  'bank_account',
  'account_number',
  'routing_number',
  'date_of_birth',
  'dob',
]);

const MONEY_FIELD_PATTERNS = Object.freeze([
  'price',
  'amount',
  'balance',
  'fee',
  'cost',
  'total',
  'subtotal',
  'salary',
  'tax',
  'revenue',
  'refund',
  'discount',
  'payment',
  'charge',
  'unit_price',
  'net_amount',
  'gross_amount',
]);

const ANNOTATION_HINT_RE =
  /\b(?:pii|encrypted|ciphertext|redacted|tokenized|hashed|masked|classified|classification|restricted|confidential|sensitive|gdpr|vault|kms|envelope)\b/i;

const BOUND_HINT_RE =
  /\b(?:max(?:imum)?|limit|bounded|at most|up to|size|bytes?|items?|elements?|chars?|characters?|length|kb|mb|<=|<\s*\d+)\b/i;

export function normalizeFieldName(name) {
  return String(name ?? '')
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/[-\s.]+/g, '_')
    .toLowerCase()
    .replace(/^_+|_+$/g, '');
}

export function matchPiiFieldName(name) {
  const norm = normalizeFieldName(name);
  if (!norm) return null;
  if (PII_FIELD_PATTERNS.includes(norm)) return norm;

  const tokens = norm.split('_');
  for (const pat of PII_FIELD_PATTERNS) {
    if (pat.includes('_')) {
      if (norm === pat || norm.endsWith(`_${pat}`) || norm.startsWith(`${pat}_`)) {
        return pat;
      }
    } else if (tokens.includes(pat)) {
      return pat;
    }
  }
  return null;
}

export function isMoneyFieldName(name) {
  const norm = normalizeFieldName(name);
  if (!norm) return false;
  if (MONEY_FIELD_PATTERNS.includes(norm)) return true;
  const tokens = norm.split('_');
  return tokens.some((t) => MONEY_FIELD_PATTERNS.includes(t));
}

export function hasPiiAnnotationText(text) {
  return ANNOTATION_HINT_RE.test(String(text ?? ''));
}

export function hasPiiAnnotationObject(obj) {
  if (!obj || typeof obj !== 'object') return false;
  for (const key of [
    'doc',
    'description',
    'classification',
    'dataClassification',
    'x-classification',
    'x-data-classification',
    'privacy',
    'sensitivity',
    'x-sensitivity',
  ]) {
    if (typeof obj[key] === 'string' && hasPiiAnnotationText(obj[key])) {
      return true;
    }
    if (typeof obj[key] === 'string' && obj[key].trim().length > 0 && /classif|sensitiv|privacy/i.test(key)) {
      return true;
    }
  }
  for (const boolKey of ['encrypted', 'redacted', 'tokenized', 'hashed', 'masked', 'x-encrypted', 'x-redacted', 'x-tokenized', 'x-pii-redacted']) {
    if (obj[boolKey] === true) return true;
  }
  if (Array.isArray(obj.tags) && obj.tags.some((t) => hasPiiAnnotationText(String(t)))) {
    return true;
  }
  return false;
}

export function hasBoundHintText(text) {
  return BOUND_HINT_RE.test(String(text ?? ''));
}
