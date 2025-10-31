<?php

namespace App\Helpers;

use Illuminate\Support\Facades\Crypt;

class TripleCipherHelper
{
    private static $charset = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=';

    // AES encryption + base64
    public static function aesEncrypt($text)
    {
        return base64_encode(Crypt::encryptString($text));
    }

    public static function aesDecrypt($cipher)
    {
        return Crypt::decryptString(base64_decode($cipher));
    }

    // Caesar Cipher
    public static function caesarEncrypt($text, $shift = 3)
    {
        $result = '';
        $len = strlen(self::$charset);
        for ($i = 0; $i < strlen($text); $i++) {
            $pos = strpos(self::$charset, $text[$i]);
            $result .= $pos === false ? $text[$i] : self::$charset[($pos + $shift) % $len];
        }
        return $result;
    }

    public static function caesarDecrypt($text, $shift = 3)
    {
        $result = '';
        $len = strlen(self::$charset);
        for ($i = 0; $i < strlen($text); $i++) {
            $pos = strpos(self::$charset, $text[$i]);
            if ($pos === false) {
                $result .= $text[$i];
            } else {
                $newPos = ($pos - $shift) % $len;
                if ($newPos < 0) $newPos += $len;
                $result .= self::$charset[$newPos];
            }
        }
        return $result;
    }

    // Vigenère Cipher
    public static function vigenereEncrypt($text, $key = 'RA123')
    {
        $result = '';
        $len = strlen(self::$charset);
        $keyLen = strlen($key);
        for ($i = 0; $i < strlen($text); $i++) {
            $pos = strpos(self::$charset, $text[$i]);
            if ($pos === false) {
                $result .= $text[$i];
            } else {
                $keyPos = strpos(self::$charset, $key[$i % $keyLen]);
                $result .= self::$charset[($pos + $keyPos) % $len];
            }
        }
        return $result;
    }

    public static function vigenereDecrypt($text, $key = 'RA123')
    {
        $result = '';
        $len = strlen(self::$charset);
        $keyLen = strlen($key);
        for ($i = 0; $i < strlen($text); $i++) {
            $pos = strpos(self::$charset, $text[$i]);
            if ($pos === false) {
                $result .= $text[$i];
            } else {
                $keyPos = strpos(self::$charset, $key[$i % $keyLen]);
                $newPos = ($pos - $keyPos) % $len;
                if ($newPos < 0) $newPos += $len;
                $result .= self::$charset[$newPos];
            }
        }
        return $result;
    }

    // Triple encryption: AES → Caesar → Vigenère
    public static function encrypt($plaintext, $caesarShift = 3, $vigenereKey = 'RA123')
    {
        $aes = self::aesEncrypt($plaintext);
        $caesar = self::caesarEncrypt($aes, $caesarShift);
        return self::vigenereEncrypt($caesar, $vigenereKey);
    }

    // Triple decryption: Vigenère → Caesar → AES
    public static function decrypt($ciphertext, $caesarShift = 3, $vigenereKey = 'RA123')
    {
        $vigenere = self::vigenereDecrypt($ciphertext, $vigenereKey);
        $caesar = self::caesarDecrypt($vigenere, $caesarShift);
        return self::aesDecrypt($caesar);
    }

    // Debug tiap layer
    public static function debugEncrypt($plaintext, $caesarShift = 3, $vigenereKey = 'RA123')
    {
        echo "Original: $plaintext\n";
        $aes = self::aesEncrypt($plaintext);
        echo "AES: $aes\n";
        $caesar = self::caesarEncrypt($aes, $caesarShift);
        echo "Caesar: $caesar\n";
        $vigenere = self::vigenereEncrypt($caesar, $vigenereKey);
        echo "Vigenere: $vigenere\n";
        return $vigenere;
    }

    public static function debugDecrypt($ciphertext, $caesarShift = 3, $vigenereKey = 'RA123')
    {
        echo "Vigenere input: $ciphertext\n";
        $caesar = self::vigenereDecrypt($ciphertext, $vigenereKey);
        echo "After Vigenère: $caesar\n";
        $aes = self::caesarDecrypt($caesar, $caesarShift);
        echo "After Caesar: $aes\n";
        $original = self::aesDecrypt($aes);
        echo "Original: $original\n";
        return $original;
    }
}
