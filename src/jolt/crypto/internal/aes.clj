(ns jolt.crypto.internal.aes
  "The javax.crypto surface of the AES block modes: Cipher.getInstance for the
  transformations SunJCE gives AES (ECB and CBC, each with NoPadding or
  PKCS5Padding, and CTR/NoPadding; bare \"AES\" is ECB/PKCS5Padding;
  GCM/NoPadding is jolt.crypto.internal.gcm), and the stateful init / update /
  doFinal over EVP with its padding off. update returns what it can process and
  holds back the rest, as the JDK's does: a partial block, and with padding on
  decryption the last whole block too, since it may be the padding. doFinal
  pads (PKCS#5) or insists on whole blocks (NoPadding)."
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

;; --- transformations ---------------------------------------------------------
;; "MODE/PADDING" (upper-cased) -> [mode padded?]; bare "AES" is ECB/PKCS5Padding.
(def ^:private transformations
  {"AES" [:ecb true]
   "AES/ECB/NOPADDING" [:ecb false] "AES/ECB/PKCS5PADDING" [:ecb true]
   "AES/CBC/NOPADDING" [:cbc false] "AES/CBC/PKCS5PADDING" [:cbc true]
   "AES/CTR/NOPADDING" [:ctr false]})

(defn- no-such-algorithm [algo]
  (jolt.host/throwable "java.security.NoSuchAlgorithmException"
                       (str "Cannot find any provider supporting " algo)))

(defn- security-error [cls msg] (jolt.host/throwable cls msg))

;; --- the engine --------------------------------------------------------------
(defn- counter-plus
  "The 16-byte big-endian counter block IV advanced by N, wrapping at 2^128."
  [iv n]
  (let [out (aclone (as-ba iv))]
    (loop [i 15 carry n]
      (if (or (neg? i) (zero? carry))
        out
        (let [v (+ (bit-and (aget out i) 0xff) (bit-and carry 0xff))]
          (aset out i (unchecked-byte v))
          (recur (dec i) (+ (bit-shift-right carry 8) (bit-shift-right v 8))))))))

(defn- run-blocks
  "data (whole blocks, or any length for CTR) under the cipher's key: CBC chains
  from :chain, CTR starts its keystream :pos bytes in."
  [self enc? data]
  (let [mode (tget self :cipher-mode) key (tget self :key)]
    (if (= :ctr mode)
      ;; the counter block for the keystream position, and the offset into it
      (let [pos (tget self :pos)
            iv (counter-plus (tget self :iv) (quot pos 16))
            skip (rem pos 16)
            ctx (openssl/cipher-context :aes :ctr :encrypt key iv)]
        (try (let [out (openssl/cipher-update ctx :encrypt (concat-bas [(byte-array skip) data]))]
               (tput! self :pos (+ pos (alength data)))
               (ba-window out skip (alength data)))
             (finally (openssl/c-cipher-ctx-free ctx))))
      (let [op (if enc? :encrypt :decrypt)
            ctx (openssl/cipher-context :aes mode op key (when (= :cbc mode) (tget self :chain)))]
        (try (let [out (openssl/cipher-update ctx op data)]
               (when (and (= :cbc mode) (pos? (alength data)))
                 ;; the next block chains from the last ciphertext block
                 (tput! self :chain (ba-window (if enc? out data) (- (alength data) 16) 16)))
               out)
             (finally (openssl/c-cipher-ctx-free ctx)))))))

(defn- reset-stream!
  "Back to the state init left: nothing held back, chaining from the IV."
  [self]
  (tput! self :chain (tget self :iv))
  (tput! self :pos 0)
  (tput! self :held (byte-array 0)))

(defn- input [data more]
  (if (= 2 (count more)) (ba-window data (first more) (second more)) (as-ba data)))

(defn- take-now
  "How many of LEN pending bytes update can process: all of them for CTR, the
  whole blocks otherwise, less the last whole block when a padded cipher
  decrypts."
  [self enc? len]
  (cond (= :ctr (tget self :cipher-mode)) len
        (or enc? (not (tget self :padded?))) (* 16 (quot len 16))
        :else (* 16 (quot (dec len) 16))))

(defn- update!
  "Cipher.update. nil for no input, as on the JDK."
  [self data more]
  (check-input :cipher data more)
  (let [in (input data more)]
    (when (pos? (alength in))
      (let [enc? (= encrypt-mode (tget self :mode))
            all (concat-bas [(tget self :held) in])
            len (alength all)
            n (take-now self enc? len)]
        (tput! self :held (ba-window all n (- len n)))
        (if (zero? n) (byte-array 0) (run-blocks self enc? (ba-window all 0 n)))))))

(defn- pkcs5-pad [bs]
  (let [p (- 16 (rem (alength bs) 16))]
    (concat-bas [bs (byte-array p (byte p))])))

(defn- pkcs5-unpad
  "bs without its PKCS#5 padding, or #f when the padding does not check."
  [bs]
  (let [n (alength bs) p (when (pos? n) (bit-and (aget bs (dec n)) 0xff))]
    (when (and p (<= 1 p 16) (<= p n)
               (every? #(= p (bit-and (aget bs %) 0xff)) (range (- n p) n)))
      (ba-window bs 0 (- n p)))))

(defn- final!
  "Cipher.doFinal: what update held back plus data, padded or as whole blocks,
  then back to the init state. A length the transformation cannot take, or
  padding that does not check, raises the JDK's IllegalBlockSizeException or
  BadPaddingException."
  [self data more]
  (let [enc? (= encrypt-mode (tget self :mode))
        padded? (tget self :padded?)
        in (if (nil? data) (byte-array 0) (input data more))
        all (concat-bas [(tget self :held) in])
        whole? (zero? (rem (alength all) 16))]
    (try
      (cond
        (= :ctr (tget self :cipher-mode)) (run-blocks self enc? all)
        (and padded? enc?) (run-blocks self true (pkcs5-pad all))
        padded?
        (do (when-not whole?
              (throw (security-error "javax.crypto.IllegalBlockSizeException"
                                     "Input length must be multiple of 16 when decrypting with padded cipher")))
            (or (pkcs5-unpad (run-blocks self false all))
                (throw (security-error "javax.crypto.BadPaddingException"
                                       (str "Given final block not properly padded. Such issues"
                                            " can arise if a bad key is used during decryption.")))))
        :else
        (do (when-not whole?
              (throw (security-error "javax.crypto.IllegalBlockSizeException"
                                     "Input length not multiple of 16 bytes")))
            (run-blocks self enc? all)))
      (finally (reset-stream! self)))))

(defn- init! [random-bytes self mode key more]
  (let [cmode (tget self :cipher-mode)
        params (first more)
        iv (when (and params (= :jolt.crypto/iv (tget params :jolt/type))) (->ba params))]
    (cond
      (and (= :ecb cmode) iv)
      (throw (security-error "java.security.InvalidAlgorithmParameterException" "ECB mode cannot use IV"))
      (and (not= :ecb cmode) (not iv) (= decrypt-mode mode))
      (throw (security-error "java.security.InvalidKeyException" "Parameters missing")))
    (tput! self :mode mode)
    (tput! self :key (->ba key))
    (tput! self :iv (when (not= :ecb cmode) (or iv (random-bytes 16))))
    (reset-stream! self)
    nil))

(defn- cipher
  "A fresh Cipher for the transformation ALGO, or the JDK's NoSuchAlgorithmException."
  [algo]
  (let [t (str/upper-case (str algo))]
    (if (= "AES/GCM/NOPADDING" t)
      (gcm/cipher)
      (let [[mode padded?] (or (transformations t) (throw (no-such-algorithm algo)))]
        (doto (tt :jolt.crypto/cipher)
          (tput! :algo (str algo)) (tput! :cipher-mode mode) (tput! :padded? padded?))))))

(defn install!
  "Register Cipher.getInstance, ENCRYPT_MODE/DECRYPT_MODE and the methods of the
  AES block-mode cipher. RANDOM-BYTES makes the IV init draws when given none."
  [random-bytes]
  (doseq [c ["javax.crypto.IllegalBlockSizeException" "javax.crypto.BadPaddingException"
             "java.security.NoSuchAlgorithmException" "java.security.InvalidKeyException"
             "java.security.InvalidAlgorithmParameterException"]]
    (jolt.host/register-class-supers! c ["java.security.GeneralSecurityException"]))
  (doseq [nm ["Cipher" "javax.crypto.Cipher"]]
    (__register-class-statics! nm {"getInstance" (fn [algo & _] (cipher algo))
                                   "ENCRYPT_MODE" encrypt-mode
                                   "DECRYPT_MODE" decrypt-mode}))
  (__register-class-methods! :jolt.crypto/cipher
    {"init" (fn [self mode key & more] (init! random-bytes self mode key more))
     "update" (fn [self data & more] (update! self data more))
     "doFinal" (fn
                 ([self] (final! self nil nil))
                 ([self data & more]
                  (check-input :cipher data more)
                  (final! self data more)))
     "getAlgorithm" (fn [self] (tget self :algo))
     "getIV" (fn [self] (some-> (tget self :iv) aclone))
     "getBlockSize" (fn [_] 16)})
  nil)
