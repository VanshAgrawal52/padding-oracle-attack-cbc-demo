/**
 * Padding Oracle Attack - Vulnerable Server
 * 
 * This server demonstrates the vulnerability of CBC-mode encryption without authentication.
 * CRITICAL FLAW: It leaks padding information through different error messages.
 * 
 * A Padding Oracle Attack exploits this information leak to decrypt ciphertext
 * without knowing the encryption key.
 */

const express = require('express');
const crypto = require('crypto');

const app = express();
app.use(express.json());

// ============================================================================
// ENCRYPTION CONFIGURATION (INSECURE - FOR DEMONSTRATION ONLY)
// ============================================================================

// Fixed key for reproducibility (in production, this would be secret and never reused)
const ENCRYPTION_KEY = crypto.scryptSync('secret_key_padding_oracle', 'salt', 16);

/**
 * Encrypts plaintext using AES-128-CBC
 * 
 * @param {string} plaintext - The data to encrypt (e.g., "user=admin")
 * @returns {string} - Format: "hex_iv:hex_ciphertext" for transmission
 */
function encrypt(plaintext) {
  // Generate a random IV for each encryption (essential for CBC mode)
  const iv = crypto.randomBytes(16);
  
  // Create cipher in CBC mode with PKCS7 padding (Node.js default)
  const cipher = crypto.createCipheriv('aes-128-cbc', ENCRYPTION_KEY, iv);
  
  // Encrypt the plaintext
  let encrypted = cipher.update(plaintext, 'utf8', 'hex');
  encrypted += cipher.final('hex');
  
  // Return IV:ciphertext (IV must be sent with ciphertext in CBC mode)
  return `${iv.toString('hex')}:${encrypted}`;
}

/**
 * Decrypts ciphertext using AES-128-CBC with padding validation
 * 
 * VULNERABILITY: This function reveals whether padding is valid or not,
 * which is the core of the Padding Oracle Attack.
 * 
 * @param {string} encryptedData - Format: "hex_iv:hex_ciphertext"
 * @returns {object} - {success: bool, message: string, plaintext?: string}
 */
function decrypt(encryptedData) {
  try {
    // Parse IV and ciphertext from the input
    const parts = encryptedData.split(':');
    if (parts.length !== 2) {
      return {
        success: false,
        message: 'Invalid format'
      };
    }
    
    const iv = Buffer.from(parts[0], 'hex');
    const ciphertext = Buffer.from(parts[1], 'hex');
    
    // Create decipher
    const decipher = crypto.createDecipheriv('aes-128-cbc', ENCRYPTION_KEY, iv);
    
    // Decrypt
    let decrypted = decipher.update(ciphertext, 'hex', 'utf8');
    
    try {
      // *** VULNERABILITY POINT ***
      // Calling final() validates the padding.
      // If padding is invalid, it throws an error with message containing "Padding"
      // This error message leak allows the attacker to detect valid padding!
      decrypted += decipher.final('utf8');
      
      return {
        success: true,
        message: 'Valid padding',
        plaintext: decrypted
      };
    } catch (err) {
      // *** CRITICAL VULNERABILITY ***
      // By distinguishing between padding errors and other errors,
      // we leak information about whether the padding is valid.
      // An attacker can use this to brute-force the plaintext!
      if (err.message.includes('Padding')) {
        return {
          success: false,
          message: 'Padding error'
        };
      } else {
        return {
          success: false,
          message: 'Other error'
        };
      }
    }
  } catch (err) {
    return {
      success: false,
      message: 'Other error'
    };
  }
}

// ============================================================================
// HTTP ENDPOINTS
// ============================================================================

/**
 * GET /token
 * 
 * Returns an encrypted token containing "user=admin"
 * The attacker's goal is to decrypt this without knowing the key.
 */
app.get('/token', (req, res) => {
  const plaintext = 'user=admin';
  const encrypted = encrypt(plaintext);
  
  res.json({
    token: encrypted,
    message: 'This token contains encrypted user data. Can you decrypt it?'
  });
});

/**
 * POST /decrypt
 * 
 * Accepts an encrypted token and attempts to decrypt it.
 * Returns whether the padding is valid, which is the oracle the attacker uses.
 * 
 * Request body: { "token": "iv:ciphertext" }
 * Response: { "success": bool, "message": "Valid padding|Padding error|Other error", "plaintext"?: string }
 */
app.post('/decrypt', (req, res) => {
  const { token } = req.body;
  
  if (!token) {
    return res.status(400).json({
      success: false,
      message: 'Token is required'
    });
  }
  
  const result = decrypt(token);
  res.json(result);
});

/**
 * GET /health
 * 
 * Simple health check endpoint
 */
app.get('/health', (req, res) => {
  res.json({ status: 'ok' });
});

// ============================================================================
// SERVER STARTUP
// ============================================================================

const PORT = process.env.PORT || 3000;
app.listen(PORT, '0.0.0.0', () => {
  console.log(`
╔════════════════════════════════════════════════════════════════╗
║   Padding Oracle Attack - VULNERABLE Server                   ║
║   AES-128-CBC WITHOUT Authentication                          ║
║   ⚠️  FOR EDUCATIONAL PURPOSES ONLY                            ║
╚════════════════════════════════════════════════════════════════╝

Server running on http://0.0.0.0:${PORT}

Endpoints:
  GET  /token           - Get encrypted "user=admin"
  POST /decrypt         - Submit token for decryption (oracle)
  GET  /health          - Health check

The server leaks padding information, enabling a Padding Oracle Attack.
Run the attacker script to recover the plaintext without the key!
  `);
});

module.exports = { encrypt, decrypt };
