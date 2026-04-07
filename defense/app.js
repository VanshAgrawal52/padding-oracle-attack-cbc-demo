/**
 * Padding Oracle Attack - Secure Server (DEFENSE)
 * 
 * This server demonstrates proper encryption practices that prevent padding oracle attacks:
 * 
 * 1. Uses AES-256-GCM (Authenticated Encryption with Additional Data)
 *    - Prevents tampering with ciphertext
 *    - Authenticates the encrypted message
 *    - Returns authentication error if ciphertext is modified
 * 
 * 2. No Error Information Leakage
 *    - All errors return the same generic message
 *    - Cannot distinguish between padding errors and authentication failures
 *    - No oracle for the attacker to exploit
 * 
 * Why this is secure:
 * - Even if the attacker modifies the ciphertext, the authentication tag fails first
 * - No information about padding validity is leaked
 * - The attacker cannot use padding oracle attack
 */

const express = require('express');
const crypto = require('crypto');

const app = express();
app.use(express.json());

// ============================================================================
// ENCRYPTION CONFIGURATION (SECURE)
// ============================================================================

// Fixed key for reproducibility (in production, use proper key management)
const ENCRYPTION_KEY = crypto.scryptSync('secret_key_defense', 'salt', 32); // 256-bit key for AES-256

/**
 * Encrypts plaintext using AES-256-GCM (Authenticated Encryption)
 * 
 * GCM mode provides:
 * - Confidentiality (encryption)
 * - Integrity (authentication)
 * - Detection of tampering
 * 
 * @param {string} plaintext - The data to encrypt (e.g., "user=admin")
 * @returns {string} - Format: "hex_iv:hex_ciphertext:hex_authTag"
 */
function encrypt(plaintext) {
  // Generate a random IV for each encryption
  // For GCM, the IV should be 96 bits (12 bytes) for best performance
  const iv = crypto.randomBytes(12);
  
  // Create an authenticated cipher in GCM mode
  // GCM automatically provides authentication
  const cipher = crypto.createCipheriv('aes-256-gcm', ENCRYPTION_KEY, iv);
  
  // Encrypt the plaintext
  let encrypted = cipher.update(plaintext, 'utf8', 'hex');
  encrypted += cipher.final('hex');
  
  // Get the authentication tag
  // This tag is computed over the plaintext and verifies it hasn't been tampered with
  const authTag = cipher.getAuthTag();
  
  // Return IV:ciphertext:authTag
  // All three must be transmitted together in GCM mode
  return `${iv.toString('hex')}:${encrypted}:${authTag.toString('hex')}`;
}

/**
 * Decrypts ciphertext using AES-256-GCM with authentication verification
 * 
 * SECURITY: This function does NOT leak any information about:
 * - Whether padding is valid (no padding check, GCM doesn't use it)
 * - Whether the authentication tag matches
 * - What type of error occurred
 * 
 * All errors return the exact same generic message.
 * 
 * @param {string} encryptedData - Format: "hex_iv:hex_ciphertext:hex_authTag"
 * @returns {object} - {success: bool, message: string, plaintext?: string}
 */
function decrypt(encryptedData) {
  try {
    // Parse the input
    const parts = encryptedData.split(':');
    if (parts.length !== 3) {
      // Return generic error regardless of format issue
      return {
        success: false,
        message: 'Invalid token'
      };
    }
    
    try {
      const iv = Buffer.from(parts[0], 'hex');
      const ciphertext = Buffer.from(parts[1], 'hex');
      const authTag = Buffer.from(parts[2], 'hex');
      
      // Create decipher with the authentication tag
      const decipher = crypto.createDecipheriv('aes-256-gcm', ENCRYPTION_KEY, iv);
      decipher.setAuthTag(authTag);
      
      // Decrypt
      let decrypted = decipher.update(ciphertext, 'hex', 'utf8');
      decrypted += decipher.final('utf8');
      
      return {
        success: true,
        message: 'Success',
        plaintext: decrypted
      };
    } catch (err) {
      // All errors (authentication failure, decryption error, padding error)
      // return the same generic message. This prevents the padding oracle attack!
      return {
        success: false,
        message: 'Invalid token'
      };
    }
  } catch (err) {
    // Outer error handling also returns generic message
    return {
      success: false,
      message: 'Invalid token'
    };
  }
}

// ============================================================================
// HTTP ENDPOINTS (Same interface as vulnerable server)
// ============================================================================

/**
 * GET /token
 * 
 * Returns an encrypted token containing "user=admin"
 * This endpoint is identical to the vulnerable server for comparison.
 */
app.get('/token', (req, res) => {
  const plaintext = 'user=admin';
  const encrypted = encrypt(plaintext);
  
  res.json({
    token: encrypted,
    message: 'Secure token with authenticated encryption'
  });
});

/**
 * POST /decrypt
 * 
 * Attempts to decrypt a token.
 * 
 * SECURITY IMPROVEMENTS:
 * 1. Uses GCM mode which includes authentication
 * 2. Returns the same error message for all failure cases
 * 3. Does not distinguish between padding errors and authentication failures
 * 4. Cannot be used as an oracle for the padding oracle attack
 * 
 * Request body: { "token": "iv:ciphertext:authTag" }
 * Response: { "success": bool, "message": "Success|Invalid token", "plaintext"?: string }
 */
app.post('/decrypt', (req, res) => {
  const { token } = req.body;
  
  if (!token) {
    return res.status(400).json({
      success: false,
      message: 'Invalid token'
    });
  }
  
  const result = decrypt(token);
  // Note: Even on success, we use a generic status that doesn't reveal the message format
  res.json(result);
});

/**
 * GET /health
 * 
 * Health check endpoint
 */
app.get('/health', (req, res) => {
  res.json({ status: 'ok' });
});

// ============================================================================
// EDUCATIONAL ENDPOINT
// ============================================================================

/**
 * GET /info
 * 
 * Provides information about the defense mechanisms
 */
app.get('/info', (req, res) => {
  res.json({
    encryption: 'AES-256-GCM',
    mode: 'Authenticated Encryption',
    defense_mechanisms: [
      'GCM provides built-in authentication',
      'Tampering detection via authentication tag',
      'No padding oracle vulnerability (GCM does not use padding)',
      'Constant-time error handling (all failures return identical message)',
      'No leakage of decryption details'
    ],
    why_secure: 'Any modification to the ciphertext or IV will cause authentication to fail, preventing the attacker from distinguishing between padding errors and authentication errors.'
  });
});

// ============================================================================
// SERVER STARTUP
// ============================================================================

const PORT = process.env.PORT || 3001;
app.listen(PORT, '0.0.0.0', () => {
  console.log(`
╔════════════════════════════════════════════════════════════════╗
║   Padding Oracle Attack - SECURE Server (DEFENSE)              ║
║   AES-256-GCM Authenticated Encryption                        ║
║   ✓ Protected Against Padding Oracle Attacks                   ║
╚════════════════════════════════════════════════════════════════╝

Server running on http://0.0.0.0:${PORT}

Endpoints:
  GET  /token           - Get encrypted "user=admin"
  POST /decrypt         - Decrypt token (protected)
  GET  /health          - Health check
  GET  /info            - Defense mechanisms

This server uses:
  ✓ AES-256-GCM (authenticated encryption)
  ✓ Generic error messages (no information leakage)
  ✓ Authentication tag verification
  
The padding oracle attack CANNOT succeed against this implementation!
  `);
});

module.exports = { encrypt, decrypt };
