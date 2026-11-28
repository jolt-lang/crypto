(ns jolt.crypto.internal.cbc
  "The javax.crypto surface of AES/CBC/PKCS5Padding: Cipher.getInstance and the
  stateful init / update / doFinal of a CBC cipher over EVP. update returns the
  whole blocks it can process and holds back the rest, as the JDK's does: on
  decryption the last whole block too, since it may be the padding. doFinal
  finishes what is held back with PKCS#5 padding."
  (:require [clojure.string :as str]
            [jolt.ffi :as ffi]
            [jolt.crypto.internal.gcm :as gcm]
            [jolt.crypto.internal.libcrypto :as lc]
            [jolt.crypto.internal.openssl :as openssl]
            [jolt.crypto.internal.support :refer [->ba as-ba ba-window check-input
                                                  concat-bas tget tput! tt with-ptrs]]))

;; Cipher.ENCRYPT_MODE / DECRYPT_MODE, the JCA's fixed values
(def ^:private encrypt-mode 1)
(def ^:private decrypt-mode 2)

(defn- evp-cipher-for [keylen]
  (case keylen 16 (lc/c-aes128) 24 (lc/c-aes192) 32 (lc/c-aes256)
    (throw (ex-info (str "AES key must be 16/24/32 bytes, got " keylen) {:keylen keylen}))))

;; --- AES-CBC (PKCS5/PKCS7 padding is EVP's CBC default) ---------------------
(defn aes-cbc
  "One-shot padded AES-CBC of data under key and iv."
  [encrypt? key iv data]
  (let [key (as-ba key) iv (as-ba iv) data (as-ba data)
        ctx (lc/c-ctx-new) ciph (evp-cipher-for (alength key)) inlen (alength data)]
    (with-ptrs [key iv data]
      (fn [keyp ivp inp]
        (let [outp (ffi/alloc (+ inlen 32)) outlp (ffi/alloc 4)
              [init upd fin] (if encrypt? [lc/c-enc-init lc/c-enc-upd lc/c-enc-fin]
                                          [lc/c-dec-init lc/c-dec-upd lc/c-dec-fin])]
          (try
            (when (not= 1 (init ctx ciph ffi/null keyp ivp)) (throw (ex-info "cipher init failed" {})))
            (when (not= 1 (upd ctx outp outlp inp inlen)) (throw (ex-info "cipher update failed" {})))
            (let [n1 (ffi/read outlp :int)]
              (when (not= 1 (fin ctx (+ outp n1) outlp))
                (throw (ex-info (if encrypt? "cipher final failed" "bad padding / wrong key") {})))
              (ffi/read-array outp (+ n1 (ffi/read outlp :int))))
            (finally (lc/c-ctx-free ctx) (ffi/free outp) (ffi/free outlp))))))))

(defn- blocks
  "Whole blocks of data, unpadded, under key from the chaining value iv."
  [encrypt? key iv data]
  (let [op (if encrypt? :encrypt :decrypt)
        ctx (openssl/cipher-context :aes :cbc op key iv)]
    (try (openssl/cipher-update ctx op data)
         (finally (openssl/c-cipher-ctx-free ctx)))))

(defn- reset-stream!
  "Back to the state init left: nothing held back, chaining from the IV."
  [self]
  (tput! self :chain (tget self :iv))
  (tput! self :held (byte-array 0)))

(defn- input [data more]
  (if (= 2 (count more)) (ba-window data (first more) (second more)) (as-ba data)))

(defn- update!
  "Cipher.update: process the whole blocks of held + data that need not wait
  for doFinal and hold back the rest. nil for no input, as on the JDK."
  [self data more]
  (check-input :cipher data more)
  (let [in (input data more)]
    (when (pos? (alength in))
      (let [enc? (= encrypt-mode (tget self :mode))
            all (concat-bas [(tget self :held) in])
            len (alength all)
            ;; decryption keeps the last whole block back: it may be the padding
            n (if enc? (* 16 (quot len 16)) (* 16 (quot (dec len) 16)))]
        (tput! self :held (ba-window all n (- len n)))
        (if (zero? n)
          (byte-array 0)
          (let [out (blocks enc? (tget self :key) (tget self :chain) (ba-window all 0 n))]
            ;; the next block chains from the last ciphertext block
            (tput! self :chain (ba-window (if enc? out all) (- n 16) 16))
            out))))))

(defn- final!
  "Cipher.doFinal: what update held back plus data, padded, then back to the
  init state. A decryption that is not whole blocks, or whose padding does not
  check, raises the JDK's IllegalBlockSizeException or BadPaddingException."
  [self data more]
  (let [enc? (= encrypt-mode (tget self :mode))
        in (if (nil? data) (byte-array 0) (input data more))
        all (concat-bas [(tget self :held) in])
        chain (tget self :chain)]
    (reset-stream! self)
    (when (and (not enc?) (not (zero? (rem (alength all) 16))))
      (throw (jolt.host/throwable "javax.crypto.IllegalBlockSizeException"
                                  "Input length must be multiple of 16 when decrypting with padded cipher")))
    (try (aes-cbc enc? (tget self :key) chain all)
         (catch clojure.lang.ExceptionInfo e
           (throw (if enc?
                    e
                    (jolt.host/throwable "javax.crypto.BadPaddingException"
                                         (str "Given final block not properly padded. Such issues"
                                              " can arise if a bad key is used during decryption."))))))))

(defn install!
  "Register Cipher.getInstance, ENCRYPT_MODE/DECRYPT_MODE and the methods of the
  AES/CBC cipher. RANDOM-BYTES makes the IV init draws when given none."
  [random-bytes]
  (doseq [c ["javax.crypto.IllegalBlockSizeException" "javax.crypto.BadPaddingException"]]
    (jolt.host/register-class-supers! c ["java.security.GeneralSecurityException"]))
  (doseq [nm ["Cipher" "javax.crypto.Cipher"]]
    (__register-class-statics! nm {"getInstance" (fn [algo & _]
                                                  (if (= "AES/GCM/NOPADDING" (str/upper-case algo))
                                                    (gcm/cipher)
                                                    (doto (tt :jolt.crypto/cipher) (tput! :algo (str algo)))))
                                   "ENCRYPT_MODE" encrypt-mode
                                   "DECRYPT_MODE" decrypt-mode}))
  (__register-class-methods! :jolt.crypto/cipher
    {"init" (fn [self mode key & more]
              (tput! self :mode mode)
              (tput! self :key (->ba key))
              (tput! self :iv (if (seq more) (->ba (first more)) (random-bytes 16)))
              (reset-stream! self)
              nil)
     "update" (fn [self data & more] (update! self data more))
     "doFinal" (fn
                 ([self] (final! self nil nil))
                 ([self data & more]
                  (check-input :cipher data more)
                  (final! self data more)))
     "getIV" (fn [self] (tget self :iv))
     "getBlockSize" (fn [_] 16)})
  nil)
