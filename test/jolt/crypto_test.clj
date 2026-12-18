(ns jolt.crypto-test
  "Drives the shims through the javax.crypto / java.security surface, exactly the
  way ring-core's session-cookie store does."
  (:require [jolt.crypto]
            [jolt.crypto.bytes :as crypto-bytes]
            [jolt.crypto.crypto :as buddy-crypto]
            [jolt.crypto.bytes-test]
            [jolt.x25519-test]
            [jolt.jca-gcm-test]
            [jolt.crypto.codecs-test]
            [jolt.crypto.padding-test]
            [jolt.crypto.nonce-test]
            [jolt.crypto.digest-stream-test]
            [jolt.crypto.hash-test]
            [jolt.crypto.mac-test]
            [jolt.crypto.kdf-test]
            [jolt.crypto.crypto-test]
            [jolt.crypto.keys-test]
            [jolt.crypto.keys-jwk-test]
            [jolt.crypto.certificates-test]
            [jolt.crypto.dsa-test]
            [jolt.crypto.util.ecdsa-test]
            [jolt.crypto.util.deflate-test]
            [jolt.crypto.x509-test :as x509-test]
            [clojure.edn :as edn]
            [clojure.string :as str]
            [clojure.test :as t]))

(import '[javax.crypto Cipher Mac])
(import '[javax.crypto.spec SecretKeySpec IvParameterSpec])
(import '[java.security SecureRandom MessageDigest KeyPairGenerator Signature KeyFactory])
(import '[java.security.spec ECGenParameterSpec X509EncodedKeySpec PKCS8EncodedKeySpec])
(import '[java.security.cert CertificateFactory X509Certificate Certificate CertificateException])

(def ^:private failures (atom 0))
(defn- check [label ok?] (println (if ok? "ok  " "FAIL") label) (when-not ok? (swap! failures inc)))

(defn- ba= [a b] (= (seq a) (seq b)))

(defn- hex [d] (apply str (map #(format "%02x" (bit-and % 0xff)) (seq d))))

(defn- unhex [s]
  (byte-array (map (fn [[a b]] (unchecked-byte (Integer/parseInt (str a b) 16)))
                   (partition 2 s))))

(def ^:private foo (byte-array (map int "foo")))
(def ^:private k (byte-array (map int "k")))

(defn- encrypt [key data]
  (let [iv (byte-array (repeatedly 16 #(rand-int 256)))
        cipher (Cipher/getInstance "AES/CBC/PKCS5Padding")]
    (.init cipher Cipher/ENCRYPT_MODE (SecretKeySpec. key "AES") (IvParameterSpec. iv))
    {:iv iv :ct (.doFinal cipher data)}))

(defn- decrypt [key iv ct]
  (let [cipher (Cipher/getInstance "AES/CBC/PKCS5Padding")]
    (.init cipher Cipher/DECRYPT_MODE (SecretKeySpec. key "AES") (IvParameterSpec. iv))
    (.doFinal cipher ct)))

(defn- test-large-input-digest []
  ;; update() used to box and retain one value per byte, then digest() walked
  ;; them all again. The fixed path is comfortably below this bound; the stock
  ;; implementation takes many times longer for the same 16 MiB input.
  (let [buf (byte-array (* 16 1024 1024))
        start (System/nanoTime)
        md (MessageDigest/getInstance "SHA-256")]
    (.update md buf)
    (.digest md)
    (let [ms (/ (- (System/nanoTime) start) 1000000.0)]
      (check (str "a 16 MiB digest completes within 5 seconds (" ms " ms)")
             (< ms 5000.0)))))

(defn- test-nil-input-buffers []
  ;; A nil input read as an empty array: digesting nil answered the digest of
  ;; nothing. The JDK raises, and each class raises its own exception.
  (let [^bytes b nil
        thrown (fn [f] (try (f) :no-throw (catch Exception e (.getSimpleName (class e)))))
        cbc (doto (Cipher/getInstance "AES/CBC/PKCS5Padding")
              (.init Cipher/ENCRYPT_MODE (SecretKeySpec. (byte-array 16) "AES") (IvParameterSpec. (byte-array 16))))
        gcm #(doto (Cipher/getInstance "AES/GCM/NoPadding")
               (.init Cipher/ENCRYPT_MODE (SecretKeySpec. (byte-array 16) "AES")
                      (javax.crypto.spec.GCMParameterSpec. 128 (byte-array 12))))
        kp (.generateKeyPair (doto (KeyPairGenerator/getInstance "EC") (.initialize 256)))
        sig (doto (Signature/getInstance "SHA256withECDSA") (.initSign (.getPrivate kp)))
        mac (doto (Mac/getInstance "HmacSHA256") (.init (SecretKeySpec. k "HmacSHA256")))]
    (check "MessageDigest digest/update of nil throw as the JDK's do"
           (= ["NullPointerException" "NullPointerException" "IllegalArgumentException"]
              [(thrown #(.digest (MessageDigest/getInstance "SHA-256") b))
               (thrown #(.update (MessageDigest/getInstance "SHA-256") b))
               (thrown #(.update (MessageDigest/getInstance "SHA-256") b 0 0))]))
    (check "Cipher doFinal and GCM updateAAD/doFinal of nil throw IllegalArgumentException"
           (= ["IllegalArgumentException" "IllegalArgumentException" "IllegalArgumentException"
               "IllegalArgumentException" "IllegalArgumentException"]
              [(thrown #(.doFinal cbc b)) (thrown #(.updateAAD (gcm) b)) (thrown #(.updateAAD (gcm) b 0 0))
               (thrown #(.doFinal (gcm) b)) (thrown #(.doFinal (gcm) b 0 0))]))
    (check "Signature.update and SecureRandom.nextBytes of nil throw as the JDK's do"
           (= ["NullPointerException" "IllegalArgumentException" "NullPointerException"]
              [(thrown #(.update sig b)) (thrown #(.update sig b 0 0))
               (thrown #(.nextBytes (SecureRandom.) b))]))
    ;; Mac.update(null) is a no-op on the JDK, and doFinal(null) is doFinal()
    (check "Mac update/doFinal of nil are the JDK's no-ops"
           (and (= :no-throw (thrown #(.update mac b)))
                (ba= (.doFinal mac b)
                     (.doFinal (doto (Mac/getInstance "HmacSHA256") (.init (SecretKeySpec. k "HmacSHA256")))))))))

(defn- test-signature-verify-nil []
  ;; JDK 21's providers each raise their own exception for a nil signature; the
  ;; windowed overload checks it before the provider sees it
  (let [^bytes b nil
        thrown (fn [f] (try (f) :no-throw (catch Exception e [(.getSimpleName (class e)) (ex-message e)])))
        verifier (fn [sig-alg kp-alg init]
                   (let [g (KeyPairGenerator/getInstance kp-alg)
                         _ (when init (.initialize g (int init)))
                         kp (.generateKeyPair g)]
                     #(doto (Signature/getInstance sig-alg) (.initVerify (.getPublic kp)) (.update foo))))]
    (doseq [[sig-alg kp-alg init expected]
            [["SHA256withECDSA" "EC" 256 ["SignatureException" "Invalid encoding for signature"]]
             ["SHA256withRSA" "RSA" 2048 ["NullPointerException" "Cannot read the array length because \"sigBytes\" is null"]]
             ["Ed25519" "Ed25519" nil ["SignatureException" "signature was null"]]]]
      (let [v (verifier sig-alg kp-alg init)]
        (check (str sig-alg " verify of nil throws as the JDK's provider does")
               (and (= expected (thrown #(.verify (v) b)))
                    (= ["IllegalArgumentException" "signature is null"] (thrown #(.verify (v) b 0 0)))))))
    (check "a nil-signature SignatureException is a GeneralSecurityException"
           (try (.verify ((verifier "Ed25519" "Ed25519" nil)) b) false
                (catch java.security.GeneralSecurityException _ true)))))

(defn- test-cbc-update-streams []
  ;; update returns the whole blocks it can and holds back the rest (on
  ;; decryption the last whole block too, since it may be the padding); the
  ;; streamed ciphertext equals the one-shot one
  (let [key (byte-array (range 16)) iv (byte-array 16 (byte 7))
        mk (fn [mode] (doto (Cipher/getInstance "AES/CBC/PKCS5Padding")
                        (.init (int mode) (SecretKeySpec. key "AES") (IvParameterSpec. iv))))
        msg (byte-array (range 40))
        one (.doFinal (mk Cipher/ENCRYPT_MODE) msg)
        e (mk Cipher/ENCRYPT_MODE)
        parts [(.update e (byte-array (range 0 5))) (.update e (byte-array (range 5 21)))
               (.update e (byte-array (range 21 35))) (.update e (byte-array 0))]
        fin (.doFinal e (byte-array (range 35 40)))
        len (fn [x] (if (nil? x) :nil (alength x)))
        d (mk Cipher/DECRYPT_MODE)
        dparts [(.update d one 0 10) (.update d one 10 22) (.update d one 32 16)]
        dfin (.doFinal d)
        thrown (fn [f] (try (f) :no-throw (catch Exception ex (.getSimpleName (class ex)))))]
    (check "Cipher.update encrypts whole blocks and doFinal pads the rest"
           (and (= [0 16 16 :nil] (mapv len parts)) (= 16 (len fin))
                (ba= one (byte-array (mapcat seq (conj (vec (remove nil? parts)) fin))))))
    (check "Cipher.update decrypts all but the last whole block"
           (and (= [0 16 16] (mapv len dparts)) (= 8 (len dfin))
                (ba= msg (byte-array (mapcat seq (conj dparts dfin))))))
    (check "after doFinal the cipher is back in its init state"
           (ba= one (.doFinal e msg)))
    (check "a bad decryption is IllegalBlockSizeException or BadPaddingException"
           (= ["IllegalBlockSizeException" "BadPaddingException"]
              [(thrown #(.doFinal (mk Cipher/DECRYPT_MODE) (byte-array 3)))
               (thrown #(.doFinal (mk Cipher/DECRYPT_MODE) (byte-array 16)))]))))

(defn- test-cipher-transformations []
  ;; each transformation pads, or refuses a partial block, as SunJCE's does;
  ;; one it does not offer is NoSuchAlgorithmException rather than AES/CBC
  (let [key (SecretKeySpec. (byte-array (range 16)) "AES")
        iv (IvParameterSpec. (byte-array 16 (byte 3)))
        mk (fn [tr mode] (let [c (Cipher/getInstance tr)]
                           (if (re-find #"(?i)ecb|^aes$" tr) (.init c (int mode) key) (.init c (int mode) key iv))
                           c))
        thrown (fn [f] (try (f) :no-throw (catch Exception e [(.getSimpleName (class e)) (ex-message e)])))
        msg (byte-array (range 37))]
    (check "NoPadding encrypts whole blocks only and decrypts without unpadding"
           (and (= 32 (alength (.doFinal (mk "AES/CBC/NoPadding" Cipher/ENCRYPT_MODE) (byte-array 32))))
                (= 32 (alength (.doFinal (mk "AES/ECB/NoPadding" Cipher/ENCRYPT_MODE) (byte-array 32))))
                (= ["IllegalBlockSizeException" "Input length not multiple of 16 bytes"]
                   (thrown #(.doFinal (mk "AES/CBC/NoPadding" Cipher/ENCRYPT_MODE) (byte-array 20))))
                (= 16 (alength (.doFinal (mk "AES/CBC/NoPadding" Cipher/DECRYPT_MODE) (byte-array 16))))))
    (check "bare AES is ECB with PKCS5 padding"
           (ba= (.doFinal (mk "AES" Cipher/ENCRYPT_MODE) msg)
                (.doFinal (mk "AES/ECB/PKCS5Padding" Cipher/ENCRYPT_MODE) msg)))
    (check "PKCS5 round trips in ECB and CBC"
           (every? (fn [tr] (ba= msg (.doFinal (mk tr Cipher/DECRYPT_MODE)
                                               (.doFinal (mk tr Cipher/ENCRYPT_MODE) msg))))
                   ["AES/ECB/PKCS5Padding" "AES/CBC/PKCS5Padding"]))
    (check "CTR streams any length, and update by update equals one shot"
           (let [one (.doFinal (mk "AES/CTR/NoPadding" Cipher/ENCRYPT_MODE) msg)
                 c (mk "AES/CTR/NoPadding" Cipher/ENCRYPT_MODE)
                 parts [(.update c msg 0 5) (.update c msg 5 20) (.doFinal c msg 25 12)]]
             (and (= 37 (alength one)) (= [5 20 12] (mapv alength parts))
                  (ba= one (byte-array (mapcat seq parts)))
                  (ba= msg (.doFinal (mk "AES/CTR/NoPadding" Cipher/DECRYPT_MODE) one)))))
    (check "transformations SunJCE does not offer for AES are NoSuchAlgorithmException"
           (every? #(= "NoSuchAlgorithmException" (first (thrown (fn [] (Cipher/getInstance %)))))
                   ["AES/CBC/PKCS7Padding" "AES/GCM/PKCS5Padding" "AES/CTR/PKCS5Padding" "AES/XYZ/NoPadding"]))
    (check "ECB refuses an IV; CBC decryption needs one"
           (= ["InvalidAlgorithmParameterException" "InvalidKeyException"]
              [(first (thrown #(.init (Cipher/getInstance "AES/ECB/NoPadding") Cipher/ENCRYPT_MODE key iv)))
               (first (thrown #(.init (Cipher/getInstance "AES/CBC/NoPadding") Cipher/DECRYPT_MODE key)))]))))

(defn- test-update-snapshots-input []
  (let [original (.getBytes "hello world")
        expected (.digest (MessageDigest/getInstance "SHA-256") original)
        input (.getBytes "hello world")
        md (MessageDigest/getInstance "SHA-256")]
    (.update md input)
    (aset input 0 (byte (int \H)))
    (check "MessageDigest.update snapshots caller bytes"
           (ba= expected (.digest md)))))

(defn- test-offset-length-overloads []
  ;; issue #12: the JVM's (bytes, off, len) overloads consume a window of the
  ;; buffer — the shape every streaming loop uses: fill a buffer, then
  ;; update(buf, 0, n) with however many bytes the read returned. off/len used
  ;; to be discarded, so the stale tail of a short read went into the digest,
  ;; mac, signature, or ciphertext.
  (let [buf (byte-array (concat (map int "abc") (repeat 61 65)))
        abc-hex "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"]
    (check "MessageDigest.update(buf, 0, 3) hashes the window"
           (= abc-hex (hex (.digest (doto (MessageDigest/getInstance "SHA-256") (.update buf 0 3))))))
    (check "MessageDigest.update(buf, off, len) honors a nonzero offset"
           (let [buf2 (byte-array (concat (repeat 5 66) (map int "abc") (repeat 56 65)))]
             (= abc-hex (hex (.digest (doto (MessageDigest/getInstance "SHA-256") (.update buf2 5 3)))))))
    (check "window and whole-array updates accumulate together"
           (= abc-hex (hex (.digest (doto (MessageDigest/getInstance "SHA-256")
                                       (.update (byte-array (map int "ab")))
                                       (.update buf 2 1))))))
    ;; digest(buf, off, len) is an OUTPUT overload on the JVM: it digests the
    ;; accumulated state, writes it into buf at off, returns the length.
    (check "MessageDigest.digest(buf, off, len) writes the digest into buf"
           (let [out (byte-array 32)
                 n (.digest (doto (MessageDigest/getInstance "SHA-256")
                              (.update (byte-array (map int "abc"))))
                            out 0 32)]
             (and (= 32 n) (= abc-hex (hex out)))))
    (check "digest(buf, off, len) throws when len is below the digest length"
           (= :threw (try (.digest (doto (MessageDigest/getInstance "SHA-256")
                                     (.update (byte-array (map int "abc"))))
                                   (byte-array 32) 0 3)
                          :no-throw (catch Exception _ :threw))))
    (check "update(buf, off, len) snapshots the window"
           (let [b (aclone buf) md (MessageDigest/getInstance "SHA-256")]
             (.update md b 0 3)
             (dotimes [i 64] (aset b i (byte 88)))
             (= abc-hex (hex (.digest md)))))
    (check "Mac.update(buf, off, len) macs the window"
           (ba= (let [m (Mac/getInstance "HmacSHA256")]
                  (.init m (SecretKeySpec. k "HmacSHA256"))
                  (.update m buf 0 3)
                  (.doFinal m))
                (let [m (Mac/getInstance "HmacSHA256")]
                  (.init m (SecretKeySpec. k "HmacSHA256")) (.doFinal m (byte-array (map int "abc"))))))
    (check "Mac.doFinal(output, off) writes into the caller's buffer"
           (let [out (byte-array 32)
                 expected (let [m (Mac/getInstance "HmacSHA256")]
                            (.init m (SecretKeySpec. k "HmacSHA256"))
                            (.doFinal m (byte-array (map int "abc"))))]
             (.doFinal (doto (Mac/getInstance "HmacSHA256")
                         (.init (SecretKeySpec. k "HmacSHA256"))
                         (.update buf 0 3))
                       out 0)
             (ba= expected out)))
    (check "Signature.update(buf, off, len) signs the window"
           (let [data (byte-array (map int "sign me"))
                 win (byte-array (concat (map int "sign me") (repeat 57 65)))
                 kp (.genKeyPair (KeyPairGenerator/getInstance "EC"))
                 s (-> (doto (Signature/getInstance "SHA256withECDSA")
                         (.initSign (.getPrivate kp)) (.update win 0 7))
                       .sign)]
             (-> (doto (Signature/getInstance "SHA256withECDSA")
                   (.initVerify (.getPublic kp)) (.update data))
                 (.verify s))))
    (check "Cipher.doFinal(buf, off, len) encrypts the window"
           (let [key (byte-array (range 16))
                 msg (byte-array (map int "the window"))
                 win (byte-array (concat (map int "the window") (repeat 54 65)))
                 enc (Cipher/getInstance "AES/CBC/PKCS5Padding")]
             (.init enc Cipher/ENCRYPT_MODE (SecretKeySpec. key "AES"))
             (ba= msg (decrypt key (.getIV enc) (.doFinal enc win 0 (alength msg))))))
    (check "a streaming read loop hashes only the bytes read"
           ;; 70000 bytes through a 64 KiB buffer: the second read is short.
           (let [data (byte-array (map #(unchecked-byte (mod % 251)) (range 70000)))
                 expected (hex (.digest (MessageDigest/getInstance "SHA-256") data))
                 in (java.io.ByteArrayInputStream. data)
                 md (MessageDigest/getInstance "SHA-256")
                 buf (byte-array 65536)]
             (loop [] (let [n (.read in buf)] (when (pos? n) (.update md buf 0 n) (recur))))
             (= expected (hex (.digest md)))))
    (check "SecretKeySpec(key, off, len, algo) keeps the window and algorithm"
           (let [spec (SecretKeySpec. (byte-array (range 32)) 8 16 "HmacSHA256")]
             (and (ba= (byte-array (range 8 24)) (.getEncoded spec))
                  (= "HmacSHA256" (.getAlgorithm spec)))))
    (check "SecretKeySpec(key, algo) reports its algorithm"
           (= "HmacSHA256" (.getAlgorithm (SecretKeySpec. k "HmacSHA256"))))
    (check "IvParameterSpec(iv, off, len) keeps the window"
           (let [key (byte-array (range 16))
                 ivs (byte-array (range 32))
                 iv (byte-array (range 4 20))
                 enc (Cipher/getInstance "AES/CBC/PKCS5Padding")]
             (.init enc Cipher/ENCRYPT_MODE (SecretKeySpec. key "AES") (IvParameterSpec. ivs 4 16))
             (ba= foo (decrypt key iv (.doFinal enc foo)))))
    (check "Signature.verify(sig, off, len) verifies the window"
           (let [data (byte-array (map int "sign me"))
                 kp (.genKeyPair (KeyPairGenerator/getInstance "EC"))
                 s (-> (doto (Signature/getInstance "SHA256withECDSA")
                         (.initSign (.getPrivate kp)) (.update data))
                       .sign)
                 padded (byte-array (concat [1 2 3] (seq s) [4 5 6]))]
             (-> (doto (Signature/getInstance "SHA256withECDSA")
                   (.initVerify (.getPublic kp)) (.update data))
                 (.verify padded 3 (alength s)))))))

;; A self-signed EC certificate: CN=jolt.test, O=Jolt, C=US, serial 0x12345678,
;; valid 2026-01-01 to 2036-01-01, ecdsa-with-SHA256. Every expected value
;; below is what OpenJDK 21's X509CertImpl answers for this same PEM.
(def ^:private test-cert-pem
  "-----BEGIN CERTIFICATE-----\nMIIBpTCCAUugAwIBAgIEEjRWeDAKBggqhkjOPQQDAjAwMRIwEAYDVQQDDAlqb2x0\nLnRlc3QxDTALBgNVBAoMBEpvbHQxCzAJBgNVBAYTAlVTMB4XDTI2MDEwMTAwMDAw\nMFoXDTM2MDEwMTAwMDAwMFowMDESMBAGA1UEAwwJam9sdC50ZXN0MQ0wCwYDVQQK\nDARKb2x0MQswCQYDVQQGEwJVUzBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABA2S\nRF8eJAyz8DfbzvJBorsdNCFbnP0TdB1eHXqFEWjZRY/Xc6vYdCx2CD6VDwMcCzk/\n5L8Gbiu48yMAv5IYu8WjUzBRMB0GA1UdDgQWBBQixWjb0UMb3v62Oyjvj/dJaC0s\nPzAfBgNVHSMEGDAWgBQixWjb0UMb3v62Oyjvj/dJaC0sPzAPBgNVHRMBAf8EBTAD\nAQH/MAoGCCqGSM49BAMCA0gAMEUCIEp4nblFz7LDjX+XqrPfhmygZW4dj9GPFaG8\nM5m01PH7AiEA/eiV4/JxqoCXlAbCvCqmBT2LiJBp9RJXOFeVu32HpkE=\n-----END CERTIFICATE-----\n")

(defn- test-x509-certificates []
  (let [cf (CertificateFactory/getInstance "X.509")
        cert (.generateCertificate cf (java.io.ByteArrayInputStream. (.getBytes test-cert-pem)))]
    (check "CertificateFactory type" (= "X.509" (.getType cf)))
    (check "X509 is recognised" (= "X509" (.getType (CertificateFactory/getInstance "X509"))))
    (check "an unknown type is a CertificateException"
           (= ["java.security.cert.CertificateException" "Bogus not found"]
              (try (CertificateFactory/getInstance "Bogus") :no-throw
                   (catch CertificateException e [(.getName (class e)) (.getMessage e)]))))
    (check "certificate type" (= "X.509" (.getType cert)))
    (check "class" (= "java.security.cert.X509Certificate" (.getName (class cert))))
    (check "instance? X509Certificate" (instance? X509Certificate cert))
    (check "instance? Certificate" (instance? Certificate cert))
    (check "subject (RFC 2253)" (= "C=US,O=Jolt,CN=jolt.test" (.getName (.getSubjectX500Principal cert))))
    (check "issuer (RFC 2253)" (= "C=US,O=Jolt,CN=jolt.test" (.getName (.getIssuerX500Principal cert))))
    (check "subject DN (RFC 1779)" (= "C=US, O=Jolt, CN=jolt.test" (.getName (.getSubjectDN cert))))
    (check "subject DN toString" (= "C=US, O=Jolt, CN=jolt.test" (str (.getSubjectDN cert))))
    (check "X500Principal getName RFC1779" (= "C=US, O=Jolt, CN=jolt.test" (.getName (.getSubjectX500Principal cert) "RFC1779")))
    (check "X500Principal equality" (= (.getSubjectX500Principal cert) (.getIssuerX500Principal cert)))
    (check "X500Principal from a string" (= (javax.security.auth.x500.X500Principal. "C=US,O=Jolt,CN=jolt.test") (.getSubjectX500Principal cert)))
    (check "serial number" (= 305419896 (.getSerialNumber cert)))
    (check "notBefore" (= 1767225600000 (.getTime (.getNotBefore cert))))
    (check "notAfter" (= 2082758400000 (.getTime (.getNotAfter cert))))
    (check "version" (= 3 (.getVersion cert)))
    (check "signature algorithm name" (= "SHA256withECDSA" (.getSigAlgName cert)))
    (check "signature algorithm OID" (= "1.2.840.10045.4.3.2" (.getSigAlgOID cert)))
    (check "public key algorithm" (= "EC" (.getAlgorithm (.getPublicKey cert))))
    (check "public key format" (= "X.509" (.getFormat (.getPublicKey cert))))
    (check "public key DER length" (= 91 (alength (.getEncoded (.getPublicKey cert)))))
    (check "encoded DER length" (= 425 (alength (.getEncoded cert))))
    (check "DER round-trips through the factory"
           (ba= (.getEncoded cert)
                (.getEncoded (.generateCertificate cf (java.io.ByteArrayInputStream. (.getEncoded cert))))))
    (check "the public key is what KeyFactory builds, so a Signature accepts it"
           (let [sig (Signature/getInstance "SHA256withECDSA")]
             (.initVerify sig (.getPublicKey cert))
             (.update sig (.getBytes "data"))
             (false? (.verify sig (byte-array [48 6 2 1 1 2 1 1])))))
    (check "the public key round-trips through KeyFactory"
           (let [kf (KeyFactory/getInstance "EC")
                 pub (.generatePublic kf (X509EncodedKeySpec. (.getEncoded (.getPublicKey cert))))]
             (ba= (.getEncoded pub) (.getEncoded (.getPublicKey cert)))))
    ;; the key carries its algorithm, so the mismatch is caught (at verify,
    ;; where this library checks it)
    (check "an RSA Signature refuses the certificate's EC key"
           (= :threw (try (let [sig (Signature/getInstance "SHA256withRSA")]
                            (.initVerify sig (.getPublicKey cert))
                            (.update sig (.getBytes "data"))
                            (.verify sig (byte-array [48 6 2 1 1 2 1 1])))
                          :no-throw
                          (catch Exception _ :threw))))
    (check "checkValidity now" (nil? (.checkValidity cert)))
    (check "checkValidity before notBefore"
           (= "java.security.cert.CertificateNotYetValidException"
              (try (.checkValidity cert (java.util.Date. 0)) :no-throw
                   (catch CertificateException e (.getName (class e))))))
    (check "checkValidity after notAfter"
           (= "java.security.cert.CertificateExpiredException"
              (try (.checkValidity cert (java.util.Date. 4102444800000)) :no-throw
                   (catch Exception e (.getName (class e))))))
    (check "a PEM bundle yields every certificate"
           (= 2 (count (.generateCertificates cf (java.io.ByteArrayInputStream. (.getBytes (str test-cert-pem test-cert-pem)))))))
    (check "equal by encoding" (= cert (.generateCertificate cf (java.io.ByteArrayInputStream. (.getBytes test-cert-pem)))))
    (check "hash by encoding" (= (hash cert) (hash (.generateCertificate cf (java.io.ByteArrayInputStream. (.getBytes test-cert-pem))))))
    (check "unparseable input is a CertificateException"
           (= ["java.security.cert.CertificateException" "Could not parse certificate: java.io.IOException: Empty input"]
              (try (.generateCertificate cf (java.io.ByteArrayInputStream. (.getBytes "not a cert"))) :no-throw
                   (catch Exception e [(.getName (class e)) (.getMessage e)]))))
    (check "toString names the subject" (str/includes? (str cert) "Subject: C=US, O=Jolt, CN=jolt.test"))))

(defn- test-native-declarations []
  ;; jolt.main/load-natives! reads exactly the platform key current-platform
  ;; selects, so a spec missing :windows has no candidates there at all and the
  ;; library fails to load before any app code runs (#11). The loader's
  ;; conventional-spelling fallback is a safety net, not a declaration.
  (let [natives (:jolt/native (edn/read-string (slurp "deps.edn")))]
    (check "deps.edn declares libcrypto and libssl"
           (= #{"crypto" "ssl"} (set (map :name natives))))
    ;; jolt loads every dependency's natives at startup, so a required one made
    ;; any app with this library in its tree refuse to start without OpenSSL,
    ;; used or not (ring-chez-adapter carries it for ring-defaults).
    (doseq [{:keys [name optional]} natives]
      (check (str name " is :optional") (true? optional)))
    (doseq [{:keys [name] :as spec} natives
            plat [:darwin :linux :windows]]
      (check (str name " declares " plat " candidates")
             (seq (get spec plat))))
    (doseq [{:keys [name windows]} natives
            dll windows]
      (check (str name " windows candidate " dll " is a DLL")
             (str/ends-with? dll ".dll")))
    ;; macOS ships unversioned libcrypto.dylib / libssl.dylib stubs in /usr/lib
    ;; that abort any process that opens them ("loading libcrypto in an unsafe
    ;; way"), and a bare unversioned name resolves to them — so a missing
    ;; OpenSSL killed the program instead of failing to load. Only real install
    ;; paths and versioned names, which dyld does not map to the stubs.
    (doseq [{:keys [name darwin]} natives
            c darwin]
      (check (str name " darwin candidate " c " cannot reach Apple's stub")
             (and (not (str/starts-with? c "/usr/lib/"))
                  (not (#{"libcrypto.dylib" "libssl.dylib"} c)))))))

(defn- test-buddy-authenticated-encryption []
  (let [key (byte-array (range 32))
        iv (byte-array (range 16))
        plaintext (byte-array (map int "Buddy-compatible authenticated encryption"))
        encrypted (buddy-crypto/encrypt plaintext key iv)]
    (check "Buddy default CBC-HMAC round-trips"
           (crypto-bytes/equals? plaintext (buddy-crypto/decrypt encrypted key iv))))
  (let [key (byte-array (range 16))
        iv (byte-array (range 12))
        aad (byte-array (range 20))
        plaintext (byte-array (map int "GCM authenticates AAD"))
        encrypted (buddy-crypto/encrypt plaintext key iv {:alg :aes128-gcm :aad aad})]
    (check "Buddy AES-GCM round-trips with AAD"
           (crypto-bytes/equals? plaintext
                                 (buddy-crypto/decrypt encrypted key iv
                                                       {:alg :aes128-gcm :aad aad})))
    (check "Buddy AES-GCM appends exactly one 128-bit tag"
           (= (+ (alength plaintext) 16) (alength encrypted)))
    (aset-byte encrypted 0 (unchecked-byte (bit-xor (aget encrypted 0) 1)))
    (check "Buddy AES-GCM tampering returns no plaintext"
           (= {:type :validation :cause :authtag}
              (try
                (buddy-crypto/decrypt encrypted key iv {:alg :aes128-gcm :aad aad})
                nil
                (catch Exception e
                  (ex-data e)))))))

(defn -main [& _]
  (test-native-declarations)
  (test-buddy-authenticated-encryption)
  (doseq [[canonical alias] [["MD5" "md5"] ["SHA-512" "sha-512"] ["SHA-256" "sHa256"]]]
    (let [input (.getBytes "abc")]
      (check (str "case-insensitive MessageDigest " alias)
             (= (hex (.digest (MessageDigest/getInstance canonical) input))
                (hex (.digest (MessageDigest/getInstance alias) input))))))
  (doseq [[a b expected] [[nil nil true] [nil [] false] [[] nil false]
                          [[] [] true] [[1 2] [1 2] true] [[3 2] [1 2] false]
                          [[1 2] [1 3] false] [[0] [0 0] false] [[0 0] [] false]]]
    (check "MessageDigest.isEqual" (= expected (MessageDigest/isEqual
                                                (when a (byte-array a))
                                                (when b (byte-array b))))))
  (test-large-input-digest)
  (test-update-snapshots-input)
  (test-nil-input-buffers)
  (test-signature-verify-nil)
  (test-cbc-update-streams)
  (test-cipher-transformations)
  (test-offset-length-overloads)
  (test-x509-certificates)
  (swap! failures + (x509-test/run))

  ;; SecureRandom fills a buffer with (probably) non-zero, varying bytes.
  (let [sr (SecureRandom.) a (byte-array 16) b (byte-array 16)]
    (.nextBytes sr a) (.nextBytes sr b)
    (check "SecureRandom fills" (= 16 (alength a)))
    (check "SecureRandom varies" (not (ba= a b))))

  ;; AES-128 round-trip
  (let [key (byte-array (range 16))
        msg (byte-array (map int "the quick brown fox jumps over the lazy dog"))
        {:keys [iv ct]} (encrypt key msg)]
    (check "AES-128 round-trips" (ba= msg (decrypt key iv ct)))
    (check "AES ciphertext differs from plaintext" (not (ba= msg ct))))

  ;; AES-256 round-trip (32-byte key picks the 256 variant)
  (let [key (byte-array (range 32))
        msg (byte-array (map int "secret"))
        {:keys [iv ct]} (encrypt key msg)]
    (check "AES-256 round-trips" (ba= msg (decrypt key iv ct))))

  ;; HMAC-SHA256: deterministic, 32 bytes, key-sensitive
  (let [data (byte-array (map int "message"))
        mac1 (let [m (Mac/getInstance "HmacSHA256")] (.init m (SecretKeySpec. (byte-array (range 16)) "HmacSHA256")) (.doFinal m data))
        mac1' (let [m (Mac/getInstance "HmacSHA256")] (.init m (SecretKeySpec. (byte-array (range 16)) "HmacSHA256")) (.doFinal m data))
        mac2 (let [m (Mac/getInstance "HmacSHA256")] (.init m (SecretKeySpec. (byte-array (range 1 17)) "HmacSHA256")) (.doFinal m data))]
    (check "HMAC is 32 bytes" (= 32 (alength mac1)))
    (check "HMAC is deterministic" (ba= mac1 mac1'))
    (check "HMAC is key-sensitive" (not (ba= mac1 mac2))))

  ;; SHA-256 of "abc" — known vector ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
  (let [md (MessageDigest/getInstance "SHA-256")
        d  (.digest md (byte-array (map int "abc")))
        hex (apply str (map #(format "%02x" (bit-and % 0xff)) (seq d)))]
    (check "SHA-256(abc) matches NIST vector"
           (= hex "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")))

  ;; update-then-digest accumulates: digest(bytes) appends to the updated
  ;; state (the JVM contract clj-uuid's digest-bytes relies on), so the split
  ;; feed equals the one-shot digest of the concatenation.
  (let [one (.digest (MessageDigest/getInstance "SHA-256") (byte-array (map int "abc")))
        two (let [md (MessageDigest/getInstance "SHA-256")]
              (.update md (byte-array (map int "ab")))
              (.digest md (byte-array (map int "c"))))
        three (let [md (MessageDigest/getInstance "SHA-256")]
                (.update md (byte-array (map int "a")))
                (.update md (byte-array (map int "b")))
                (.digest md (byte-array (map int "c"))))]
    (check "update then digest equals one-shot" (ba= one two))
    (check "updates accumulate across calls" (ba= one three)))

  ;; MD5 of "abc" — known vector 900150983cd24fb0d6963f7d28e17f72
  (let [md (MessageDigest/getInstance "MD5")
        d  (.digest md (byte-array (map int "abc")))
        hex (apply str (map #(format "%02x" (bit-and % 0xff)) (seq d)))]
    (check "MD5(abc) matches known vector"
           (= hex "900150983cd24fb0d6963f7d28e17f72")))

  ;; SHA-2 family over "foo" — hex vectors measured on the reference JVM
  (doseq [[algo len expected]
          [["MD5"     16 "acbd18db4cc2f85cedef654fccc4a4d8"]
           ["SHA-1"   20 "0beec7b5ea3f0fdbc95d0dd47f3c5bc275da8a33"]
           ["SHA-224" 28 "0808f64e60d58979fcb676c96ec938270dea42445aeefcd3a4e6f8db"]
           ["SHA-256" 32 "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae"]
           ["SHA-384" 48 "98c11ffdfdd540676b1a137cb1a22b2a70350c9a44171d6b1180c6be5cbb2ee3f79d532c8a1dd9ef2e8e08e752a3babb"]
           ["SHA-512" 64 "f7fbba6e0636f890e56fbbf3283e524c6fa3204ae298382d624741d0dc6638326e282c41be5e4254d8820772c5518a2c5a8c0c7f7eda19594a7eb539453e1ed7"]]]
    (let [d (.digest (MessageDigest/getInstance algo) foo)]
      (check (str algo "(foo) is " len " bytes") (= len (alength d)))
      (check (str algo "(foo) matches JVM vector") (= expected (hex d)))))

  ;; the dashless spelling resolves to the same digest
  (check "SHA512 alias matches SHA-512"
         (= (hex (.digest (MessageDigest/getInstance "SHA-512") foo))
            (hex (.digest (MessageDigest/getInstance "SHA512") foo))))

  ;; HMAC over "foo" with key "k" — hex vectors measured on the reference JVM
  ;; (HmacSHA384 measured via OpenSSL; its SHA-256/512 outputs match the JVM
  ;; vectors byte-for-byte, so the measurement is authoritative)
  (doseq [[algo len expected]
          [["HmacSHA1"   20 "7a19f035e2380ef9611f621a635ee1062418880a"]
           ["HmacSHA256" 32 "dc9652dbf73f8c8e4f8d522960bd624b011981816111ce435979a911e929aba5"]
           ["HmacSHA384" 48 "fbd8da1a4a002a279c5bfe96950f7c4b893467b63accb010bde2ec380169101a81f541e968e8ac71391fd4d2740e45c4"]
           ["HmacSHA512" 64 "5df9826d89479edcc2aa25c2336798fca37f760ddc249adc96843692bea2c71610d4e14ba2580181bd86ac6f0f71bf4b1e2bc1c15fe28a1c97a5bebd0b355166"]]]
    (let [m (Mac/getInstance algo)]
      (.init m (SecretKeySpec. k algo))
      (let [d (.doFinal m foo)]
        (check (str algo "(k, foo) is " len " bytes") (= len (alength d)))
        (check (str algo "(k, foo) matches JVM vector") (= expected (hex d)))
        (check (str algo " getMacLength") (= len (.getMacLength m))))))

  ;; unknown algorithms throw, naming the algorithm
  (let [msg (try (MessageDigest/getInstance "WHIRLPOOL") nil
                 (catch Exception e (.getMessage e)))]
    (check "unknown MessageDigest algorithm throws naming it"
           (= msg "unsupported MessageDigest algorithm: WHIRLPOOL")))
  (let [msg (try (Mac/getInstance "HmacWHIRLPOOL") nil
                 (catch Exception e (.getMessage e)))]
    (check "unknown Mac algorithm throws naming it"
           (= msg "unsupported Mac algorithm: HmacWHIRLPOOL")))

  ;; --- EC keys and ECDSA ----------------------------------------------------
  ;; A P-256 keypair encodes to the same lengths the JVM produces: 91 bytes of
  ;; X.509 SubjectPublicKeyInfo, and a PKCS#8 PrivateKeyInfo. OpenSSL's PKCS#8
  ;; carries the optional public key where the JDK's does not, so the private
  ;; length legitimately differs from the JDK's 67; both parse on either side.
  (let [kpg (doto (KeyPairGenerator/getInstance "EC") (.initialize (ECGenParameterSpec. "secp256r1")))
        kp  (.genKeyPair kpg)
        pub (.getEncoded (.getPublic kp))
        priv (.getEncoded (.getPrivate kp))
        data (byte-array (map int "sign me"))]
    (check "P-256 public key is a 91-byte X.509 SPKI" (= 91 (alength pub)))
    (check "P-256 public key DER starts with SEQUENCE" (= 0x30 (bit-and (aget pub 0) 0xff)))
    (check "public key reports EC / X.509" (and (= "EC" (.getAlgorithm (.getPublic kp)))
                                                (= "X.509" (.getFormat (.getPublic kp)))))
    (check "private key reports EC / PKCS#8" (and (= "EC" (.getAlgorithm (.getPrivate kp)))
                                                  (= "PKCS#8" (.getFormat (.getPrivate kp)))))
    (check "two keypairs differ" (not (ba= pub (.getEncoded (.getPublic (.genKeyPair kpg))))))

    ;; sign / verify round-trip through KeyFactory, the way a caller who has
    ;; only the encoded bytes has to do it
    (let [kf (KeyFactory/getInstance "EC")
          sk (.generatePrivate kf (PKCS8EncodedKeySpec. priv))
          pk (.generatePublic kf (X509EncodedKeySpec. pub))
          sig (doto (Signature/getInstance "SHA256withECDSA") (.initSign sk) (.update data))
          s (.sign sig)]
      (check "ECDSA signature is a DER SEQUENCE" (= 0x30 (bit-and (aget s 0) 0xff)))
      (check "signature verifies"
             (-> (doto (Signature/getInstance "SHA256withECDSA") (.initVerify pk) (.update data))
                 (.verify s)))
      (check "Signature.update snapshots caller bytes"
             (let [input (byte-array (map int "sign me"))
                   signer (doto (Signature/getInstance "SHA256withECDSA")
                            (.initSign sk)
                            (.update input))]
               (aset input 0 (byte (int \S)))
               (-> (doto (Signature/getInstance "SHA256withECDSA")
                     (.initVerify pk)
                     (.update data))
                   (.verify (.sign signer)))))
      (check "tampered data fails"
             (not (-> (doto (Signature/getInstance "SHA256withECDSA") (.initVerify pk)
                        (.update (byte-array (map int "sign ME"))))
                      (.verify s))))
      (check "a malformed signature is false, not a throw"
             (false? (-> (doto (Signature/getInstance "SHA256withECDSA") (.initVerify pk) (.update data))
                         (.verify (byte-array 8)))))
      (check "another key's signature fails"
             (let [other (.getPublic (.genKeyPair kpg))]
               (not (-> (doto (Signature/getInstance "SHA256withECDSA") (.initVerify other) (.update data))
                        (.verify s)))))
      ;; update accumulates, so a split feed signs the same bytes as one call
      (check "split update matches a single update"
             (-> (doto (Signature/getInstance "SHA256withECDSA") (.initVerify pk)
                   (.update (byte-array (map int "sign")))
                   (.update (byte-array (map int " me"))))
                 (.verify s)))))

  ;; Known-answer vector: key and signature generated on the reference JVM
  ;; (Clojure 1.12.3 / SHA256withECDSA). Verifying it here proves the shims
  ;; interoperate with real JVM output rather than only with themselves.
  (let [pub  (unhex "3059301306072a8648ce3d020106082a8648ce3d03010703420004188cdf274dba76ea09c9bcf7c4f8bb4dc821a3cb3ec469db466feebc99b4a720f6fb0950fc87b12ed9f1954a28a4af697f4233a053f8567a6ae889875c286e0f")
        priv (unhex "3041020100301306072a8648ce3d020106082a8648ce3d0301070427302502010104208ba51c78232e7814c60584a588cd117946b2bb6ae0cb375b5e9b78eec6f6ff0f")
        sig  (unhex "304402202938601226d18b8468496a204ee30cfa17a53b96fc0dd6db73612f6cf328c8770220703004f1f2be8836a7c208d8195158eca27d1334a42750d7fe47d798251147b0")
        data (byte-array (map int "jolt-crypto ECDSA known-answer vector"))
        kf   (KeyFactory/getInstance "EC")
        pk   (.generatePublic kf (X509EncodedKeySpec. pub))]
    (check "verifies a signature produced by the JVM"
           (-> (doto (Signature/getInstance "SHA256withECDSA") (.initVerify pk) (.update data))
               (.verify sig)))
    ;; the JDK's shorter PKCS#8 (no embedded public key) parses too, and a
    ;; signature made from it verifies against the JVM-generated public key
    (check "signs with the JDK's 67-byte PKCS#8"
           (let [sk (.generatePrivate kf (PKCS8EncodedKeySpec. priv))
                 s  (-> (doto (Signature/getInstance "SHA256withECDSA") (.initSign sk) (.update data))
                        .sign)]
             (-> (doto (Signature/getInstance "SHA256withECDSA") (.initVerify pk) (.update data))
                 (.verify s)))))

  ;; the other digests and curves resolve, and .initialize takes a key size
  (doseq [algo ["SHA1withECDSA" "SHA384withECDSA" "SHA512withECDSA"]]
    (let [kp (.genKeyPair (KeyPairGenerator/getInstance "EC"))
          data (byte-array (map int "multi-digest"))
          s (-> (doto (Signature/getInstance algo) (.initSign (.getPrivate kp)) (.update data)) .sign)]
      (check (str algo " round-trips")
             (-> (doto (Signature/getInstance algo) (.initVerify (.getPublic kp)) (.update data))
                 (.verify s)))))
  ;; Lengths measured on the reference JVM. prime256v1 and P-256 are aliases the
  ;; JDK's provider does not take; accepting them is a superset, not a divergence.
  (doseq [[curve len] [["secp256r1" 91] ["NIST P-256" 91] ["prime256v1" 91] ["P-256" 91]
                       ["secp384r1" 120] ["secp521r1" 158]]]
    (let [kpg (doto (KeyPairGenerator/getInstance "EC") (.initialize (ECGenParameterSpec. curve)))]
      (check (str curve " public key is " len " bytes")
             (= len (alength (.getEncoded (.getPublic (.genKeyPair kpg))))))))
  (let [kpg (doto (KeyPairGenerator/getInstance "EC") (.initialize 384))]
    (check "initialize(int) selects the P-curve of that size"
           (= 120 (alength (.getEncoded (.getPublic (.genKeyPair kpg)))))))

  ;; --- RSA keys and RSASSA-PKCS1-v1_5 ----------------------------------------
  ;; RSA generateKeyPair: the default is 2048, the public encoding is the
  ;; 294-byte X.509 SPKI a JVM produces for a 2048-bit key, and sign/verify
  ;; goes through the same KeyFactory path as EC.
  (let [kpg (KeyPairGenerator/getInstance "RSA")
        kp  (.genKeyPair kpg)
        pub (.getEncoded (.getPublic kp))
        priv (.getEncoded (.getPrivate kp))
        data (byte-array (map int "sign me"))]
    (check "RSA public key is a 294-byte X.509 SPKI" (= 294 (alength pub)))
    (check "RSA public key DER starts with SEQUENCE" (= 0x30 (bit-and (aget pub 0) 0xff)))
    (check "RSA keys report RSA" (and (= "RSA" (.getAlgorithm (.getPublic kp)))
                                       (= "RSA" (.getAlgorithm (.getPrivate kp)))
                                       (= "X.509" (.getFormat (.getPublic kp)))
                                       (= "PKCS#8" (.getFormat (.getPrivate kp)))))
    (check "two RSA keypairs differ" (not (ba= pub (.getEncoded (.getPublic (.genKeyPair kpg))))))

    (let [kf (KeyFactory/getInstance "RSA")
          sk (.generatePrivate kf (PKCS8EncodedKeySpec. priv))
          pk (.generatePublic kf (X509EncodedKeySpec. pub))
          s  (-> (doto (Signature/getInstance "SHA256withRSA") (.initSign sk) (.update data)) .sign)]
      ;; PKCS#1 v1.5 is a fixed-width ciphertext, not a DER structure: 256
      ;; bytes for a 2048-bit modulus.
      (check "RSA signature is 256 bytes" (= 256 (alength s)))
      (check "RSA signature verifies"
             (-> (doto (Signature/getInstance "SHA256withRSA") (.initVerify pk) (.update data))
                 (.verify s)))
      (check "RSA tampered data fails"
             (not (-> (doto (Signature/getInstance "SHA256withRSA") (.initVerify pk)
                        (.update (byte-array (map int "sign ME"))))
                      (.verify s))))
      (check "RSA split update matches a single update"
             (-> (doto (Signature/getInstance "SHA256withRSA") (.initVerify pk)
                   (.update (byte-array (map int "sign")))
                   (.update (byte-array (map int " me"))))
                 (.verify s))))
    (check "an RSA key size below the minimum is rejected"
           (= "RSA key size must be between 512 and 16384 bits, got 256"
              (try (.initialize (KeyPairGenerator/getInstance "RSA") 256)
                   nil (catch Exception e (.getMessage e))))))

  ;; RSA digests beyond SHA-256 round-trip too
  (doseq [algo ["SHA1withRSA" "SHA384withRSA" "SHA512withRSA"]]
    (let [kp (.genKeyPair (doto (KeyPairGenerator/getInstance "RSA") (.initialize 2048)))
          data (byte-array (map int "multi-digest"))
          s (-> (doto (Signature/getInstance algo) (.initSign (.getPrivate kp)) (.update data)) .sign)]
      (check (str algo " round-trips")
             (-> (doto (Signature/getInstance algo) (.initVerify (.getPublic kp)) (.update data))
                 (.verify s)))))

  ;; Known-answer vector: an OpenSSL-generated 2048-bit key and a
  ;; SHA256withRSA signature over "jolt-crypto RSA known-answer vector"
  ;; (`openssl dgst -sha256 -sign`). Verifying it here proves the shims
  ;; interoperate with real OpenSSL/JVM output, and signing with the same
  ;; PKCS#8 key proves the parse direction.
  (let [pub  (unhex (str "30820122300d06092a864886f70d01010105000382010f003082010a0282010100aa143b7a2496530acc272dfb72194697f24669453ffb2cc869d549eacb39d9439cfdfc373b765265d4d2c3364009"
                        "28197e73d3579f9dcf74c42261f4bbf11cf1e6dd8924048335edb3180546c5b2d1b7887608b250fa2095a467e85c84d55bdbb513ffea291fe753bf3ac42a84eb113590efa7b2369c347d9cf5f14da9f89b4cd6869e4336f98c425e3cba0f7ea3b3aca58d114afe813fba44d92752e7351974d1f90f897be01ef0bcbb32fb582c92213db24bc4652d1053b33c800a987beea260948b3d96917e1cf7ed58dee655f74d5045735be28ed9e61d91d01d6bc513b6281df168b4b7c89820a5d348decaa932e38e9dd667db633dbbbe9ca2a84a6fb10203010001"))
        priv (unhex (str "308204bd020100300d06092a864886f70d0101010500048204a7308204a30201000282010100aa143b7a2496530acc272dfb72194697f24669453ffb2cc869d549eacb39d9439cfdfc373b765265d4d2c3364009"
                        "28197e73d3579f9dcf74c42261f4bbf11cf1e6dd8924048335edb3180546c5b2d1b7887608b250fa2095a467e85c84d55bdbb513ffea291fe753bf3ac42a84eb113590efa7b2369c347d9cf5f14da9f89b4cd6869e4336f98c425e3cba0f7ea3b3aca58d114afe813fba44d92752e7351974d1f90f897be01ef0bcbb32fb582c92213db24bc4652d1053b33c800a987beea260948b3d96917e1cf7ed58dee655f74d5045735be28ed9e61d91d01d6bc513b6281df168b4b7c89820a5d348decaa932e38e9dd667db633dbbbe9ca2a84a6fb1020301000102820100075b21a96a3cb031c6dba8f2f79fdd3c4427c474d0cc19c73f4090d65d5ccea74c7a75b6a3d53dc216bed8df974c6e1610308d42fc6dd463adf9f8b79f8b519faac7091fec2c0aa091bee7b78464740a9695d851720c276da173370b0d59b703dd2494cc7963de5af269e5c31b0599b471e4d3a173183572fb5f6dc4d8a59e7dd592727c72b0a7f217456087187c96c1ff140b3d5a9ab02692cf551de1a16e7d1989c926f921018d067abf7efe81700860a5dd76e853db1fe9e8c58f109ebafecf0fa2433cd5ae8426081dd1f0a059196ec88010a807289d6568e6d0abc83d846ccfe7a476e9526a32f5ef1452ac5f612ffe77674e572f927f0ccc65bcddbc6302818100ee1633dcccd34e4d8dd2129474865c5676a067748cc88bc67fb7a9db0a2a3b008312567f1a9954ae13ef074fdb1ff3006093c1b06f76278114441cfa1d416c360098b7689262bf2e43b1c150fe454d486d36e10dfb38c4f3d872ab4e6be4c275aa58456c4ef1d4bf09f38401328a3087e44da19c3796b3e76191e06108c42dc302818100b6e02186534a4407c2c8263232d491da82bbdd3c8f6e7c4b4a21171f03fc45aeb1e5cd6db3b107c33899c6cf7aa97f20cd61e79ed6cd7e22aecdce543f4701fda489dd6acbd5361301b323673606d830b360522a7dd1aa811a264db70e9b1035ab37622a233ad638f856a2b562386db06d6cd7c2a233cdc1dcb315b5f89f917b028181009dc3a29c2631c30a4af6b00f2563bf1e203f4c2e83f783ff85b40b5eb4cea50842d24cf4ae8879ff5c0021053e7b5e479ab76e3a5eb1999dc3f31a8c76045b1331b4009ccf9b9579afabc320cb4cdad82a5e9a24ec9a828fde96a58332a58461f9fdc20af208f7639bd17c605ac00d468ef70e26f902e8b5630709fae29734870281800410cd8dfff209bb26706eb0f50256cfc5d24963dc487788f0f7f55ca2290c9f8aa2f2433b187774b6a06c9416450867814968edd616b17431f0af629e198508cf8ca51887b990bf316d7b1f034b79a8f383f3afb026662502a0d15f7d7aa30c9e66d7ceda03a7d99263d2b037a3cb847d9a4addafdf78f6936283dc0ccff75b0281805dae7cbf9b2e1650716e31006c6cbad54e99d8cea5cc672304fd67014ff4229621991737fa4af31387cfb549742bfaf328b4099ca591522c063d58fc88036b8d91fb2e190b7f3641b161b00a2e273592590e970cf62750c8cb66d9002ee427a6dfcbac0e009a12ed7e3c134d0392912ad8bc568c84a2491f17278e72fe9ed1db"))
        sig  (unhex "6737a97d23186a02d5625a003ef782b342a49bb00ef048466b850bdb60c917594cd5c2c969a9a0cb8df5e3af8ca992db2d8e050017ea446218afee618d7f136ccba863a4441c01df12269010c95d25011afa7afc48f113569c0e175d88f9fe873c0028522e785d39de798577765feb77d54ecbf0b65e9166e0629a1b0ba812f3a620a687fd21dd5929650c9c52d533e560b702bbe32b2803921cf506fb7e3af9eaddbe84133ddeb93c781a70967ccd9c68c929032269a496ee4ed1168467fbe1d4a294e6ff5d9a3e9f8beb4f99a746bf76c1b3a613044cf7000e96bb8247a91bf875329151f08b4cf951b90883b5347f3f83934ebbf652d7446b589c7a4aebb1")
        data (byte-array (map int "jolt-crypto RSA known-answer vector"))
        kf   (KeyFactory/getInstance "RSA")
        pk   (.generatePublic kf (X509EncodedKeySpec. pub))]
    (check "verifies an RSA signature produced by OpenSSL"
           (-> (doto (Signature/getInstance "SHA256withRSA") (.initVerify pk) (.update data))
               (.verify sig)))
    (check "signs with an OpenSSL-generated PKCS#8 RSA key"
           (let [sk (.generatePrivate kf (PKCS8EncodedKeySpec. priv))
                 s  (-> (doto (Signature/getInstance "SHA256withRSA") (.initSign sk) (.update data))
                        .sign)]
             (-> (doto (Signature/getInstance "SHA256withRSA") (.initVerify pk) (.update data))
                 (.verify s)))))
  ;; A key of the other algorithm is refused rather than quietly signed with:
  ;; EVP takes the primitive from the key, so nothing but this check keeps
  ;; SHA256withRSA from handing back an ECDSA signature.
  (let [eckp  (.genKeyPair (KeyPairGenerator/getInstance "EC"))
        rsakp (.genKeyPair (KeyPairGenerator/getInstance "RSA"))
        data  (byte-array (map int "sign me"))]
    (check "SHA256withRSA refuses an EC key"
           (= "key algorithm mismatch: expected RSA, got EC"
              (try (-> (doto (Signature/getInstance "SHA256withRSA")
                         (.initSign (.getPrivate eckp)) (.update data)) .sign)
                   nil (catch Exception e (.getMessage e)))))
    (check "SHA256withECDSA refuses an RSA key"
           (= "key algorithm mismatch: expected EC, got RSA"
              (try (-> (doto (Signature/getInstance "SHA256withECDSA")
                         (.initSign (.getPrivate rsakp)) (.update data)) .sign)
                   nil (catch Exception e (.getMessage e)))))
    (check "an EC KeyFactory refuses an RSA key"
           (= "key algorithm mismatch: expected EC, got RSA"
              (try (.generatePublic (KeyFactory/getInstance "EC")
                                    (X509EncodedKeySpec. (.getEncoded (.getPublic rsakp))))
                   nil (catch Exception e (.getMessage e)))))
    (check "an RSA KeyFactory refuses an EC key"
           (= "key algorithm mismatch: expected RSA, got EC"
              (try (.generatePrivate (KeyFactory/getInstance "RSA")
                                     (PKCS8EncodedKeySpec. (.getEncoded (.getPrivate eckp))))
                   nil (catch Exception e (.getMessage e))))))

  ;; unknown algorithms and curves throw, naming what was asked for
  (check "unknown Signature algorithm throws naming it"
         (= "unsupported Signature algorithm: SHA256withDSA"
            (try (Signature/getInstance "SHA256withDSA") nil (catch Exception e (.getMessage e)))))
  (check "unknown curve throws naming it"
         (= "unsupported EC curve: brainpoolP256r1"
            (try (.initialize (KeyPairGenerator/getInstance "EC") (ECGenParameterSpec. "brainpoolP256r1"))
                 nil (catch Exception e (.getMessage e)))))
  (check "a non-EC/RSA KeyPairGenerator throws naming it"
         (= "unsupported KeyPairGenerator algorithm: DSA"
            (try (KeyPairGenerator/getInstance "DSA") nil (catch Exception e (.getMessage e)))))
  (check "an unsupported KeyFactory throws naming it"
         (= "unsupported KeyFactory algorithm: DH"
            (try (KeyFactory/getInstance "DH") nil (catch Exception e (.getMessage e)))))
  (check "garbage key bytes are rejected at generatePublic"
         (= "not a valid DER-encoded key"
            (try (.generatePublic (KeyFactory/getInstance "EC") (X509EncodedKeySpec. (byte-array 10)))
                 nil (catch Exception e (.getMessage e)))))
  (check "garbage RSA key bytes are rejected at generatePublic"
         (= "not a valid DER-encoded key"
            (try (.generatePublic (KeyFactory/getInstance "RSA") (X509EncodedKeySpec. (byte-array 10)))
                 nil (catch Exception e (.getMessage e)))))

  ;; --- Ed25519 ----------------------------------------------------------------
  ;; RFC 8032 §7.1's test vectors: Ed25519 is deterministic, so the signature
  ;; bytes are fixed. The keys go in as the DER a JVM's getEncoded writes:
  ;; SubjectPublicKeyInfo and PKCS#8 around the raw 32 bytes, OID 1.3.101.112.
  (let [spki #(unhex (str "302a300506032b6570032100" %))
        pkcs8 #(unhex (str "302e020100300506032b657004220420" %))
        vectors [{:secret "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
                  :public "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
                  :message ""
                  :signature (str "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555"
                                  "fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")}
                 {:secret "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"
                  :public "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
                  :message "72"
                  :signature (str "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da0"
                                  "85ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")}]]
    (doseq [[i {:keys [secret public message signature]}] (map-indexed vector vectors)
            algo ["Ed25519" "EdDSA"]]
      (let [kf (KeyFactory/getInstance algo)
            sk (.generatePrivate kf (PKCS8EncodedKeySpec. (pkcs8 secret)))
            pk (.generatePublic kf (X509EncodedKeySpec. (spki public)))
            msg (unhex message)
            s (.sign (doto (Signature/getInstance algo) (.initSign sk) (.update msg)))]
        (check (str "RFC 8032 test " (inc i) " signs to the RFC's bytes (" algo ")")
               (= signature (hex s)))
        (check (str "RFC 8032 test " (inc i) " verifies (" algo ")")
               (.verify (doto (Signature/getInstance algo) (.initVerify pk) (.update msg))
                        (unhex signature)))
        (check (str "an Ed25519 key reports EdDSA, as the JDK's does (" algo ")")
               (and (= "EdDSA" (.getAlgorithm pk)) (= "EdDSA" (.getAlgorithm sk))))
        (check (str "KeyFactory keeps the DER it was given (" algo ")")
               (and (= (hex (spki public)) (hex (.getEncoded pk)))
                    (= (hex (pkcs8 secret)) (hex (.getEncoded sk)))))))

    (let [kp (.generateKeyPair (KeyPairGenerator/getInstance "Ed25519"))
          pk (.getPublic kp)
          sk (.getPrivate kp)
          data (.getBytes "rigging specification")
          sign (fn [d] (.sign (doto (Signature/getInstance "Ed25519") (.initSign sk) (.update d))))
          verify (fn [d sig] (.verify (doto (Signature/getInstance "Ed25519") (.initVerify pk) (.update d)) sig))
          s (sign data)]
      (check "a generated Ed25519 public key is a 44-byte SubjectPublicKeyInfo"
             (and (= 44 (alength (.getEncoded pk)))
                  (str/starts-with? (hex (.getEncoded pk)) "302a300506032b6570032100")))
      (check "a generated Ed25519 private key is PKCS#8 with the Ed25519 OID"
             (str/includes? (subs (hex (.getEncoded sk)) 0 32) "300506032b6570"))
      (check "a generated keypair reports EdDSA" (= "EdDSA" (.getAlgorithm pk)))
      (check "an Ed25519 signature is 64 bytes" (= 64 (alength s)))
      (check "Ed25519 is deterministic" (= (hex s) (hex (sign data))))
      (check "a generated keypair verifies its own signature" (verify data s))
      (check "a signature over other data does not verify" (not (verify (.getBytes "other data") s)))
      (check "a tampered signature does not verify"
             (not (verify data (let [t (aclone s)] (aset-byte t 0 (unchecked-byte (inc (aget t 0)))) t))))
      (check "update in pieces signs the concatenation"
             (= (hex s)
                (hex (.sign (doto (Signature/getInstance "Ed25519") (.initSign sk)
                              (.update (.getBytes "rigging ")) (.update (.getBytes "specification")))))))
      (check "an Ed25519 public key round-trips through KeyFactory"
             (let [pk' (.generatePublic (KeyFactory/getInstance "Ed25519")
                                        (X509EncodedKeySpec. (.getEncoded pk)))]
               (.verify (doto (Signature/getInstance "Ed25519") (.initVerify pk') (.update data)) s)))
      (check "initialize takes Ed25519's one size, 255 bits"
             (= 44 (alength (.getEncoded (.getPublic (.generateKeyPair
                                                      (doto (KeyPairGenerator/getInstance "Ed25519")
                                                        (.initialize 255))))))))
      (check "initialize refuses any other size"
             (= :threw (try (.initialize (KeyPairGenerator/getInstance "Ed25519") 256)
                            :no-throw (catch Exception _ :threw))))
      (check "EdDSA is the same generator"
             (= "EdDSA" (.getAlgorithm (.getPublic (.generateKeyPair (KeyPairGenerator/getInstance "EdDSA"))))))

      ;; a key of the other algorithm is refused, as the JDK refuses it
      (let [ec (.generateKeyPair (KeyPairGenerator/getInstance "EC"))]
        (check "an Ed25519 Signature refuses an EC key"
               (= :threw (try (.sign (doto (Signature/getInstance "Ed25519") (.initSign (.getPrivate ec))
                                       (.update data)))
                              :no-throw (catch Exception _ :threw))))
        (check "an ECDSA Signature refuses an Ed25519 key"
               (= :threw (try (.sign (doto (Signature/getInstance "SHA256withECDSA") (.initSign sk)
                                       (.update data)))
                              :no-throw (catch Exception _ :threw))))
        (check "an EC KeyFactory refuses Ed25519 DER"
               (= :threw (try (.generatePublic (KeyFactory/getInstance "EC")
                                               (X509EncodedKeySpec. (.getEncoded pk)))
                              :no-throw (catch Exception _ :threw))))
        (check "an Ed25519 KeyFactory refuses EC DER"
               (= :threw (try (.generatePublic (KeyFactory/getInstance "Ed25519")
                                               (X509EncodedKeySpec. (.getEncoded (.getPublic ec))))
                              :no-throw (catch Exception _ :threw)))))))

  ;; java.security.SecureRandom — the whole surface, because this registration
  ;; overrides jolt's native class whenever this namespace loads. A narrower shim
  ;; here silently removed nextInt/nextLong from any program that required
  ;; jolt.crypto for something unrelated.
  (let [r (java.security.SecureRandom.)]
    (check "nextBytes fills the buffer"
           (let [b (byte-array 32)] (.nextBytes r b) (> (count (distinct (seq b))) 8)))
    (check "generateSeed returns the requested length" (= 32 (alength (.generateSeed r 32))))
    (check "nextInt bound stays in range"
           (every? #(and (>= % 0) (< % 10)) (repeatedly 500 #(.nextInt r 10))))
    (check "nextInt bound covers the range" (= 10 (count (distinct (repeatedly 500 #(.nextInt r 10))))))
    (check "nextInt is not a constant" (> (count (distinct (repeatedly 200 #(.nextInt r)))) 190))
    (check "nextLong is not a constant" (> (count (distinct (repeatedly 200 #(.nextLong r)))) 190))
    (check "nextDouble is in [0,1)" (every? #(and (>= % 0.0) (< % 1.0)) (repeatedly 200 #(.nextDouble r))))
    (check "nextFloat is in [0,1)" (every? #(and (>= % 0.0) (< % 1.0)) (repeatedly 200 #(.nextFloat r))))
    (check "nextBoolean yields both" (= #{true false} (set (repeatedly 200 #(.nextBoolean r)))))
    (check "setSeed does not break the generator" (do (.setSeed r 42) (int? (.nextInt r 100))))
    (check "a non-positive bound throws"
           (= :threw (try (.nextInt r 0) :no-throw (catch Exception e :threw))))
    (check "getInstance returns a working generator"
           (int? (.nextInt (java.security.SecureRandom/getInstance "SHA1PRNG") 100)))
    (check "getInstanceStrong returns a working generator"
           (int? (.nextInt (java.security.SecureRandom/getInstanceStrong) 100))))

  (let [{:keys [fail error]} (t/run-tests 'jolt.x25519-test 'jolt.crypto.bytes-test
                                          'jolt.jca-gcm-test
                                          'jolt.crypto.codecs-test
                                          'jolt.crypto.padding-test
                                          'jolt.crypto.nonce-test
                                          'jolt.crypto.digest-stream-test
                                          'jolt.crypto.hash-test
                                          'jolt.crypto.mac-test
                                          'jolt.crypto.kdf-test
                                          'jolt.crypto.crypto-test
                                          'jolt.crypto.keys-test
                                          'jolt.crypto.keys-jwk-test
                                          'jolt.crypto.certificates-test
                                          'jolt.crypto.dsa-test
                                          'jolt.crypto.util.ecdsa-test
                                          'jolt.crypto.util.deflate-test)]
    (swap! failures + fail error))

  (if (zero? @failures)
    (println "\nALL CRYPTO TESTS PASSED")
    (do (println "\n" @failures "FAILURES") (System/exit 1))))
