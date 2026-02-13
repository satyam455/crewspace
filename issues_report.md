Vulnerability Analysis & Mitigation Report
1. # Security Analysis Report: Smart Contract Integration

## Executive Summary
This report identifies critical and moderate security vulnerabilities in the Qatar prediction smart contract integration. The issues range from missing signature validation to potential replay attacks and insufficient input validation.

---

## 1. Smart Contract Security Issues

### Issue 1.1: Missing Signature Validation in Prediction.tsx
**Severity:**  **CRITICAL**

**File:** `components/qatar/Prediction.tsx`

**Problem:**
The component accepts a `signature` prop and submits it directly to the smart contract without verifying:
1. The signature was signed by the current connected wallet (`address`)
2. The signature corresponds to the expected message payload
3. The signature hasn't been tampered with

**Current Code:**
```typescript
const onSubmit = async () => {
  if (!prediction || !chain || !address || !signature || !collabContract || isLoading || isSubmitted || !deadline) return;
  try {
    setIsLoading(true);
    // @ts-ignore
    const transactionHash = await collabContract.write.saveStamp(['qatar2022', prediction.ipfs, deadline, signature]);
```

**Risks:**
- **Replay attacks**: Old signatures could be reused
- **Signature forgery**: Invalid signatures waste gas
- **Unauthorized submissions**: Signatures from other users could be submitted
- **Poor UX**: Failed transactions due to invalid signatures cost users gas

**Resolution:**
```typescript
import { verifyMessage } from 'viem';

const onSubmit = async () => {
  if (!prediction || !chain || !address || !signature || !collabContract || isLoading || isSubmitted || !deadline) return;
  
  try {
    setIsLoading(true);
    
    // Construct the expected message that should have been signed
    const message = `Predict: ${prediction.ipfs}\nDeadline: ${deadline}\nAddress: ${address}\nChain: ${chain.id}`;
    
    // Verify the signature matches the current user's address
    const isValid = await verifyMessage({
      address: address,
      message: message,
      signature: signature,
    });
    
    if (!isValid) {
      toast.error(
        <Message 
          title="Invalid Signature" 
          message="The signature does not match your wallet address" 
        />
      );
      setIsLoading(false);
      return;
    }
    
    ReactGA.event({ action: 'qatar', category: 'Click', label: 'quizsub' });
    const transactionHash = await collabContract.write.saveStamp([
      'qatar2022', 
      prediction.ipfs, 
      deadline, 
      signature
    ]);
    // ... rest of the code
```

---

### Issue 1.2: No Contract Address Validation
**Severity:**  **HIGH**

**File:** `utils/getContract.ts`

**Problem:**
The `getContract` function accepts an `address` parameter without validation:
1. No check if the address is properly formatted
2. No check for zero address (`0x0000000000000000000000000000000000000000`)
3. No check for common invalid addresses

**Current Code:**
```typescript
export const getContract = <TAbi extends Abi | unknown[]>({
  abi,
  address,
  publicClient,
  walletClient,
}: {
  abi: TAbi;
  address: Address;
  walletClient?: WalletClient;
  publicClient?: PublicClient;
}) => {
  const c = viemGetContract({
    abi,
    address,
    publicClient: publicClient,
    walletClient: walletClient,
  });
```

**Risks:**
- **App crashes**: Malformed addresses cause runtime errors
- **Wasted gas**: Calls to zero address or invalid contracts
- **Poor debugging**: Unclear error messages when address is wrong
- **Configuration errors**: Typos in environment variables go unnoticed

**Resolution:**
```typescript
import { Address, erc20ABI, isAddress } from 'wagmi';
import { Abi, PublicClient, WalletClient, getContract as viemGetContract, zeroAddress } from 'viem';

export const getContract = <TAbi extends Abi | unknown[]>({
  abi,
  address,
  publicClient,
  walletClient,
}: {
  abi: TAbi;
  address: Address;
  walletClient?: WalletClient;
  publicClient?: PublicClient;
}) => {
  // Validate address format (checksummed Ethereum address)
  if (!isAddress(address)) {
    throw new Error(`Invalid contract address format: ${address}`);
  }
  
  // Prevent zero address
  if (address.toLowerCase() === zeroAddress.toLowerCase()) {
    throw new Error('Contract address cannot be the zero address (0x0000...)');
  }
  
  const c = viemGetContract({
    abi,
    address,
    publicClient: publicClient,
    walletClient: walletClient,
  });
  
  return {
    ...c,
    account: walletClient?.account,
    chain: walletClient?.chain,
  };
};

export const getErc20Contract = (address: Address, walletClient?: WalletClient, publicClient?: PublicClient) => {
  // Validation already happens in getContract
  return getContract({ abi: erc20ABI, address, walletClient, publicClient });
};
```

---

## 2. Additional Security Issues Identified

### Issue 2.1: Missing Deadline Validation
**Severity:**  **HIGH**

**File:** `components/qatar/Prediction.tsx`

**Problem:**
The `deadline` prop is passed to the contract without validation:
- No check if deadline is in the future
- No check if deadline is reasonable (not too far in future)
- Could accept expired deadlines

**Current Code:**
```typescript
const transactionHash = await collabContract.write.saveStamp(['qatar2022', prediction.ipfs, deadline, signature]);
```

**Risks:**
- Users could submit predictions after events have concluded
- Expired deadlines waste gas on failed transactions
- Time-based logic could be exploited

**Resolution:**
```typescript
const onSubmit = async () => {
  if (!prediction || !chain || !address || !signature || !collabContract || isLoading || isSubmitted || !deadline) return;
  
  try {
    setIsLoading(true);
    
    // Validate deadline is in the future
    const currentTimestamp = Math.floor(Date.now() / 1000);
    if (deadline <= currentTimestamp) {
      toast.error(
        <Message 
          title="Deadline Expired" 
          message="The prediction deadline has already passed" 
        />
      );
      setIsLoading(false);
      return;
    }
    
    // Optional: Check deadline is not too far in future (e.g., 1 year)
    const maxDeadline = currentTimestamp + (365 * 24 * 60 * 60); // 1 year
    if (deadline > maxDeadline) {
      toast.error(
        <Message 
          title="Invalid Deadline" 
          message="Deadline cannot be more than 1 year in the future" 
        />
      );
      setIsLoading(false);
      return;
    }
    
    // ... signature verification and contract call
```

---

### Issue 2.2: No Chain ID Validation in Signature
**Severity:**  **HIGH**

**File:** `components/qatar/Prediction.tsx`

**Problem:**
Signatures don't include chain ID verification, allowing potential cross-chain replay attacks.

**Risks:**
- Signatures valid on one chain could be replayed on another
- Users could be tricked into signing for wrong network

**Resolution:**
```typescript
// When constructing the message for signing (this should happen elsewhere in your app)
const message = `Predict: ${prediction.ipfs}\nDeadline: ${deadline}\nAddress: ${address}\nChain ID: ${ARCANA_CHAIN_ID}`;

// In onSubmit, verify chain matches
if (chain?.id !== ARCANA_CHAIN_ID) {
  toast.error(
    <Message 
      title="Wrong Network" 
      message="Please switch to Arcana network" 
    />
  );
  setIsLoading(false);
  return;
}
```

---

### Issue 2.3: Unsafe Type Assertion
**Severity:**  **MEDIUM**

**File:** `components/qatar/Prediction.tsx`

**Problem:**
The code uses `// @ts-ignore` to bypass TypeScript type checking:

```typescript
// @ts-ignore
const transactionHash = await collabContract.write.saveStamp(['qatar2022', prediction.ipfs, deadline, signature]);
```

**Risks:**
- Type errors could slip through at runtime
- Future refactoring could break this code silently
- Makes debugging harder

**Resolution:**
```typescript
// Option 1: Properly type the contract
import { Hash } from 'viem';

interface CollabContractWrite {
  saveStamp: (args: [string, string, number, Hash]) => Promise<Hash>;
}

// Then in your hook or wherever collabContract is defined, type it properly

// Option 2: Use proper typing in the call
const transactionHash = await collabContract.write.saveStamp([
  'qatar2022', 
  prediction.ipfs, 
  deadline, 
  signature
] as const);
```

---

### Issue 2.4: Prediction IPFS Hash Not Validated
**Severity:**  **MEDIUM**

**File:** `components/qatar/Prediction.tsx`

**Problem:**
The `prediction.ipfs` value is sent to the contract without validation:
- No check if IPFS hash format is valid
- No check if the hash corresponds to actual content
- Random selection could pick undefined prediction

**Current Code:**
```typescript
const keys = Object.keys(predictions);
setPrediction(predictions[keys[Math.floor(Math.random() * 4)]]);
```

**Risks:**
- Invalid IPFS hashes could be submitted
- Math.random() * 4 assumes exactly 4 predictions (brittle code)
- Could submit empty or malformed data

**Resolution:**
```typescript
// Add IPFS hash validation
const isValidIpfsHash = (hash: string): boolean => {
  // IPFS CIDv0 (Qm...) or CIDv1 (bafy...)
  return /^(Qm[1-9A-HJ-NP-Za-km-z]{44}|bafy[a-z0-9]{49,})$/.test(hash);
};

const onSubmit = async () => {
  // ... existing checks
  
  if (!prediction.ipfs || !isValidIpfsHash(prediction.ipfs)) {
    toast.error(
      <Message 
        title="Invalid Prediction" 
        message="Prediction data is malformed" 
      />
    );
    setIsLoading(false);
    return;
  }
  
  // ... rest of submission
};

// Fix random selection
useEffect(() => {
  if (!collabContract || !address) return;
  collabContract.read
    .readStamp([address, 'qatar2022'])
    .then((res: string | undefined) => {
      if (res) {
        const key = res.split('ipfs://')[1];
        const item = predictions[key];
        if (item) {
          setPrediction(item);
          setAnswer(item.answer);
          setIsSubmitted(true);
        } else {
          console.error('Invalid prediction key:', key);
          selectRandomPrediction();
        }
      } else {
        selectRandomPrediction();
      }
    })
    .catch((error: any) => {
      console.error('Error reading stamp:', error);
      selectRandomPrediction();
    });
}, [collabContract, address]);

// Helper function
const selectRandomPrediction = () => {
  const keys = Object.keys(predictions);
  if (keys.length === 0) {
    console.error('No predictions available');
    return;
  }
  const randomIndex = Math.floor(Math.random() * keys.length); // Use keys.length, not hardcoded 4
  setPrediction(predictions[keys[randomIndex]]);
  setAnswer(undefined);
  setIsSubmitted(false);
};
```

---

### Issue 2.5: Missing Error Handling Details
**Severity:** **MEDIUM**

**File:** `components/qatar/Prediction.tsx`

**Problem:**
Error handling is generic and doesn't provide useful information:

```typescript
catch (error: any) {
  if (error.error && error.error.data) {
    toast.error(<Message title="Ah shit, here we go again" message="save error" />);
  }
  setIsLoading(false);
}
```

**Risks:**
- Users don't understand why transactions failed
- Debugging is difficult
- Important error states might be missed

**Resolution:**
```typescript
catch (error: any) {
  console.error('Submission error:', error);
  
  let errorMessage = 'An unexpected error occurred';
  
  // Handle specific error types
  if (error.message?.includes('user rejected')) {
    errorMessage = 'Transaction was cancelled';
  } else if (error.message?.includes('insufficient funds')) {
    errorMessage = 'Insufficient funds for gas';
  } else if (error.message?.includes('nonce')) {
    errorMessage = 'Transaction nonce error. Please try again.';
  } else if (error.error?.data?.message) {
    errorMessage = error.error.data.message;
  } else if (error.message) {
    errorMessage = error.message;
  }
  
  toast.error(
    <Message 
      title="Transaction Failed" 
      message={errorMessage} 
    />
  );
  
  setIsLoading(false);
}
```

---

### Issue 2.6: Race Condition in State Updates
**Severity:**  **MEDIUM**

**File:** `components/qatar/Prediction.tsx`

**Problem:**
Multiple state updates could cause race conditions:
- `setIsSubmitted(true)` happens in both `useEffect` and `onSubmit`
- No cleanup on unmount during async operations
- State could be stale during async calls

**Resolution:**
```typescript
useEffect(() => {
  if (!collabContract || !address) return;
  
  let cancelled = false; // Prevent state updates after unmount
  
  collabContract.read
    .readStamp([address, 'qatar2022'])
    .then((res: string | undefined) => {
      if (cancelled) return;
      
      if (res) {
        const key = res.split('ipfs://')[1];
        const item = predictions[key];
        if (item) {
          setPrediction(item);
          setAnswer(item.answer);
          setIsSubmitted(true);
        }
      } else {
        selectRandomPrediction();
      }
    })
    .catch((error: any) => {
      if (cancelled) return;
      console.error(error);
      selectRandomPrediction();
    });
  
  return () => {
    cancelled = true; // Cleanup
  };
}, [collabContract, address]);
```

---

### Issue 2.7: Missing Input Sanitization
**Severity:**  **MEDIUM**

**File:** `components/qatar/Prediction.tsx`

**Problem:**
User-controlled data (answer selection) is not validated before display:
- `answer.name` is rendered directly in JSX
- `answer.img` URL is not validated
- Could allow XSS if data source is compromised

**Resolution:**
```typescript
// Validate answer selection
const onSelectAnswer = (item: PredictionOption) => {
  // Ensure the selected answer is from valid options
  if (prediction && prediction.options.includes(item)) {
    setAnswer(item);
  } else {
    console.error('Invalid answer selection');
    toast.error(
      <Message 
        title="Invalid Selection" 
        message="Please select a valid option" 
      />
    );
  }
};

// Validate image URLs
const isValidImageUrl = (url: string): boolean => {
  try {
    const parsedUrl = new URL(url);
    return ['http:', 'https:'].includes(parsedUrl.protocol) && 
           /\.(jpg|jpeg|png|gif|webp)$/i.test(parsedUrl.pathname);
  } catch {
    return false;
  }
};

// In the render:
{answer && isValidImageUrl(answer.img) ? (
  <img 
    loading="lazy" 
    width={185} 
    className="rounded" 
    src={answer.img} 
    alt={answer.name || 'Prediction option'} 
    onError={(e) => {
      e.currentTarget.src = '/images/placeholder.png'; // Fallback image
    }}
  />
) : null}
```

---

### Issue 2.8: Hard-coded Magic String
**Severity:**  **LOW**

**File:** `components/qatar/Prediction.tsx`

**Problem:**
The event identifier `'qatar2022'` is hard-coded in multiple places:

**Resolution:**
```typescript
// At the top of the file
const EVENT_ID = 'qatar2022' as const;

// Use throughout
collabContract.write.saveStamp([EVENT_ID, prediction.ipfs, deadline, signature]);
collabContract.read.readStamp([address, EVENT_ID]);
```

---




2. Authentication & Authorization
Issue 2.1: Missing Token Revocation
Files: 
backend/middlewares/user_actions/auth.js
, 
backend/models/userModel.js

The Problem: The application uses JWTs for authentication. The isAuthenticatedUser middleware verifies the token signature and expiration, but does not check if the token has been revoked.

Scenario: A user changes their password or suspects compromise. They reset their password.
Vulnerability: The OLD token (issued before password reset) remains valid until its natural expiration (which could be days). An attacker holding a stolen token retains access even after the legitimate user changes their password.
Resolution: Implement a tokenVersion counter in the User model.

Modify User Model: Add tokenVersion: { type: Number, default: 0 }.
Login/Token Generation: Include tokenVersion in the JWT payload.
Auth Middleware: Fetch the user and compare token.tokenVersion with user.tokenVersion. If they don't match, reject the request.
Password Reset/Logout: Increment user.tokenVersion in the database, instantly invalidating all old tokens.
3. Input Validation
Issue 3.1: Stored XSS in Profile Update
File: 
backend/controllers/userController.js
 (Function updateProfile)

The Problem: The application directly assigns req.body.name to the user profile without sanitization.

Code: name: req.body.name
Vulnerability: An attacker can send a standard XSS payload (e.g., <script>alert(1)</script>) as their name. This script is stored in the database. Any admin dashboard or other user viewing this profile will execute the malicious script (Stored Cross-Site Scripting).
Resolution: Sanitize inputs before saving.

javascript
// Proposed Fix
const validator = require('validator');
// In updateProfile:
const newUserData = {
    name: validator.escape(req.body.name), // Transforms <script> to &lt;script&gt;
    email: req.body.email,
}
Issue 3.2: Weak Password Validation in Reset Flow
File: 
backend/controllers/userController.js

The Problem: The registerUser function in 
userModel.js
 has minLength: [8, ...], but improper updates or direct updates might bypass strict checks if not carefully managed. More importantly, the resetPassword and updatePassword controllers often rely on Mongoose validation, which only checks length but not complexity (numbers, symbols).

Vulnerability: Users can set weak passwords like "password123", making them susceptible to brute-force attacks.
Resolution: Enforce password complexity manually or with a validator.

javascript
// Proposed Fix in userController.js (and userModel.js)
const strongPasswordRegex = /^(?=.*\d)(?=.*[a-z])(?=.*[A-Z])(?=.*[^a-zA-Z0-9]).{8,}$/;
if (!strongPasswordRegex.test(req.body.password)) {
    return next(new ErrorHandler("Password must be strong (8+ chars, 1 uppercase, 1 symbol)", 400));
}