  (function() {
    // DOM elements
    const passwordOutput = document.getElementById('passwordOutput');
    const copyBtn = document.getElementById('copyBtn');
    const generateBtn = document.getElementById('generateBtn');
    const lengthSlider = document.getElementById('lengthSlider');
    const lengthValue = document.getElementById('lengthValue');
    const uppercaseCheck = document.getElementById('uppercaseCheck');
    const lowercaseCheck = document.getElementById('lowercaseCheck');
    const numbersCheck = document.getElementById('numbersCheck');
    const symbolsCheck = document.getElementById('symbolsCheck');
    
    // strength bars and text
    const bar1 = document.getElementById('bar1');
    const bar2 = document.getElementById('bar2');
    const bar3 = document.getElementById('bar3');
    const bar4 = document.getElementById('bar4');
    const strengthTextSpan = document.getElementById('strengthText');

    // Character pools
    const UPPER = 'ABCDEFGHJKLMNPQRSTUVWXYZ';    // removed confusing I,O for readability but fine
    const LOWER = 'abcdefghijkmnopqrstuvwxyz';
    const NUMBERS = '23456789';                  // avoid 0,1 sometimes similar to O,I
    const SYMBOLS = '!@#$%^&*()_+[]{}<>?,-./';

    // But we'll use full standard for better randomness, but let's keep extended symbols safe
    // For more clarity, full symbols set
    const FULL_SYMBOLS = '!@#$%^&*()_+[]{}|;:,.<>?';

    // Helper to get active charset based on checkboxes
    function getCharacterSet() {
      let chars = '';
      if (uppercaseCheck.checked) chars += UPPER;
      if (lowercaseCheck.checked) chars += LOWER;
      if (numbersCheck.checked) chars += NUMBERS;
      if (symbolsCheck.checked) chars += FULL_SYMBOLS;
      return chars;
    }

    // Fisher-Yates shuffle to increase randomness (optional but ensures uniform distribution)
    // We'll generate cryptographically strong random values using crypto API when possible
    function secureRandomInt(max) {
      if (window.crypto && window.crypto.getRandomValues) {
        const array = new Uint32Array(1);
        window.crypto.getRandomValues(array);
        return array[0] % max;
      } else {
        return Math.floor(Math.random() * max);
      }
    }

    // Generate password with guaranteed inclusion of each selected type (for better strength)
    function generatePassword(length) {
      let charset = getCharacterSet();
      if (charset.length === 0) {
        // fallback: if nothing selected, enable all temporarily to avoid infinite loop
        return 'SelectCharsetError';
      }
      
      // List of active types flags for guaranteed inclusion
      const includeUpper = uppercaseCheck.checked;
      const includeLower = lowercaseCheck.checked;
      const includeNumbers = numbersCheck.checked;
      const includeSymbols = symbolsCheck.checked;
      
      // If length is less than number of selected types, we need to adjust or just generate without guarantee
      let selectedCount = (includeUpper?1:0)+(includeLower?1:0)+(includeNumbers?1:0)+(includeSymbols?1:0);
      let finalLength = Math.max(length, selectedCount);
      
      let passwordChars = [];
      
      // Guarantee at least one char from each active group
      if (includeUpper) {
        let pool = UPPER;
        let randIdx = secureRandomInt(pool.length);
        passwordChars.push(pool[randIdx]);
      }
      if (includeLower) {
        let pool = LOWER;
        let randIdx = secureRandomInt(pool.length);
        passwordChars.push(pool[randIdx]);
      }
      if (includeNumbers) {
        let pool = NUMBERS;
        let randIdx = secureRandomInt(pool.length);
        passwordChars.push(pool[randIdx]);
      }
      if (includeSymbols) {
        let pool = FULL_SYMBOLS;
        let randIdx = secureRandomInt(pool.length);
        passwordChars.push(pool[randIdx]);
      }
      
      // Fill the rest with random characters from full charset
      for (let i = passwordChars.length; i < finalLength; i++) {
        let randIdx = secureRandomInt(charset.length);
        passwordChars.push(charset[randIdx]);
      }
      
      // Shuffle the array to avoid predictable pattern (guaranteed chars at beginning)
      for (let i = passwordChars.length - 1; i > 0; i--) {
        const j = secureRandomInt(i + 1);
        [passwordChars[i], passwordChars[j]] = [passwordChars[j], passwordChars[i]];
      }
      
      let generated = passwordChars.join('');
      // if generated length > required length due to selectedCount < length but finalLength may be greater, slice it.
      if (generated.length > length) {
        generated = generated.slice(0, length);
      } else if (generated.length < length && charset.length > 0) {
        // edge: if length > finalLength due to selected count bigger? no. but safe fill
        while(generated.length < length) {
          generated += charset[secureRandomInt(charset.length)];
        }
      }
      return generated;
    }
    
    // Evaluate password strength based on length, complexity, character variety
    function evaluateStrength(password) {
      let score = 0;
      const len = password.length;
      // length contribution
      if (len >= 8) score += 1;
      if (len >= 12) score += 1;
      if (len >= 16) score += 1;
      if (len >= 20) score += 1;
      
      // variety checks
      let hasUpper = /[A-Z]/.test(password);
      let hasLower = /[a-z]/.test(password);
      let hasNumber = /[0-9]/.test(password);
      let hasSymbol = /[^A-Za-z0-9]/.test(password);
      
      let varietyCount = (hasUpper?1:0)+(hasLower?1:0)+(hasNumber?1:0)+(hasSymbol?1:0);
      if (varietyCount >= 2) score += 1;
      if (varietyCount >= 3) score += 1;
      if (varietyCount >= 4) score += 1;
      
      // extra boost for length beyond 14 and high variety
      if (len > 14 && varietyCount >= 3) score += 1;
      if (len > 18 && varietyCount >= 4) score += 1;
      
      // clamp score between 0-4 for 4 bars
      let finalScore = Math.min(4, Math.floor(score / 1.2) + (len > 8 ? 0 : 0));
      // More accurate mapping
      if (len <= 6) finalScore = Math.min(finalScore, 1);
      if (varietyCount <= 1 && len < 10) finalScore = 0;
      finalScore = Math.min(4, Math.max(0, finalScore));
      
      // special dynamic: if only one char type and length < 10 => weak
      if (varietyCount === 1 && len < 12) finalScore = 0;
      else if (varietyCount === 1 && len >= 12) finalScore = Math.min(finalScore, 1);
      else if (varietyCount === 2 && len < 8) finalScore = Math.min(finalScore, 1);
      else if (varietyCount === 2 && len >= 12) finalScore = Math.max(finalScore, 2);
      else if (varietyCount >= 3 && len >= 14) finalScore = Math.max(finalScore, 3);
      else if (varietyCount >= 4 && len >= 16) finalScore = 4;
      else if (varietyCount >= 3 && len >= 10) finalScore = Math.max(finalScore, 2);
      
      // fine tune boundaries
      if (finalScore === 0 && (varietyCount > 1 && len > 6)) finalScore = 1;
      return Math.min(4, Math.max(0, finalScore));
    }
    
    // Update strength bars UI
    function updateStrengthMeter(password) {
      const strength = evaluateStrength(password);
      // reset bars
      const bars = [bar1, bar2, bar3, bar4];
      bars.forEach((bar, idx) => {
        if (idx < strength) {
          bar.classList.add('active');
        } else {
          bar.classList.remove('active');
        }
      });
      let strengthText = '';
      switch(strength) {
        case 0: strengthText = 'Very Weak'; break;
        case 1: strengthText = 'Weak'; break;
        case 2: strengthText = 'Fair'; break;
        case 3: strengthText = 'Strong'; break;
        case 4: strengthText = 'Very Strong'; break;
        default: strengthText = 'Medium';
      }
      strengthTextSpan.textContent = strengthText;
      // add extra color nuance? optional
      if (strength === 0 || strength === 1) strengthTextSpan.style.color = '#f98b8b';
      else if (strength === 2) strengthTextSpan.style.color = '#f9d77e';
      else if (strength === 3) strengthTextSpan.style.color = '#9bdc9b';
      else strengthTextSpan.style.color = '#b2ffcf';
    }
    
    // main generate and display
    function refreshPassword() {
      let length = parseInt(lengthSlider.value, 10);
      if (isNaN(length)) length = 14;
      
      const charset = getCharacterSet();
      if (charset.length === 0) {
        passwordOutput.value = '⚠️ Select at least one option';
        updateStrengthMeter('');   // reset bars to empty
        barsReset();
        strengthTextSpan.textContent = 'Invalid';
        return;
      }
      
      let newPassword = generatePassword(length);
      // Extra safety: if password contains error msg
      if (newPassword === 'SelectCharsetError') {
        passwordOutput.value = '⚠️ Enable character types';
        barsReset();
        strengthTextSpan.textContent = 'Error';
        return;
      }
      
      passwordOutput.value = newPassword;
      updateStrengthMeter(newPassword);
    }
    
    function barsReset() {
      [bar1, bar2, bar3, bar4].forEach(bar => bar.classList.remove('active'));
    }
    
    // copy to clipboard with toast
    async function copyToClipboard() {
      const textToCopy = passwordOutput.value;
      if (!textToCopy || textToCopy.includes('⚠️') || textToCopy === 'SelectCharsetError') {
        showToast('❌ No valid password to copy', 1500);
        return;
      }
      try {
        await navigator.clipboard.writeText(textToCopy);
        showToast('✅ Copied! Password in clipboard', 1500);
      } catch (err) {
        // fallback for older browsers
        const textarea = document.createElement('textarea');
        textarea.value = textToCopy;
        document.body.appendChild(textarea);
        textarea.select();
        document.execCommand('copy');
        document.body.removeChild(textarea);
        showToast('📋 Copied (fallback)', 1500);
      }
    }
    
    let toastTimeout;
    function showToast(message, duration = 1800) {
      const toast = document.getElementById('toastMsg');
      if (!toast) return;
      toast.textContent = message;
      toast.style.opacity = '1';
      if (toastTimeout) clearTimeout(toastTimeout);
      toastTimeout = setTimeout(() => {
        toast.style.opacity = '0';
      }, duration);
    }
    
    // sync slider & display length
    function syncLength() {
      const val = lengthSlider.value;
      lengthValue.innerText = val;
      refreshPassword();
    }
    
    // event listeners
    generateBtn.addEventListener('click', () => {
      refreshPassword();
    });
    
    copyBtn.addEventListener('click', copyToClipboard);
    
    lengthSlider.addEventListener('input', () => {
      const val = lengthSlider.value;
      lengthValue.innerText = val;
      refreshPassword();
    });
    
    // when checkboxes change -> regenerate password
    const checkboxes = [uppercaseCheck, lowercaseCheck, numbersCheck, symbolsCheck];
    checkboxes.forEach(cb => {
      cb.addEventListener('change', () => {
        // ensure at least one remains checked? if none, we just show error
        if (!uppercaseCheck.checked && !lowercaseCheck.checked && !numbersCheck.checked && !symbolsCheck.checked) {
          // allow but we will show error message in generator
          refreshPassword();
        } else {
          refreshPassword();
        }
      });
    });
    
    // initial generation
    refreshPassword();
    
    // extra: re-evaluate strength on any manual edit (none, but robust)
    // Add style active for default length 14 strong char
  })();