(ns jolt.crypto.internal.digest-streams
  "java.security.DigestOutputStream and DigestInputStream: stream wrappers over
  a MessageDigest. Every byte written or read also updates the digest while
  on(true), and on(false) pauses digesting without pausing the stream. The
  wrapped stream is driven through its own methods so native jolt streams,
  reify streams and our shims all work."
  (:require [jolt.crypto.internal.support :refer [null-array-npe table? tget tput! tt]])
  (:import [java.io ByteArrayOutputStream EOFException IOException]))

(defn- digest-output-stream? [x]
  (and (table? x) (= :jolt.crypto/digest-out (tget x :jolt/type))))

(defn- digest-input-stream? [x]
  (and (table? x) (= :jolt.crypto/digest-in (tget x :jolt/type))))

(defn- digest-byte! [digest b]
  (.update digest (unchecked-byte (bit-and b 0xff))))

(defn- digest-window! [digest b off len]
  (.update digest b off len))

(defn- check-window
  "Reject a nil buffer or out-of-range window as the JDK's streams do. Jolt's
  native ByteArrayInputStream read does not check the upper bound itself."
  [b off len]
  (when (nil? b) (throw (null-array-npe "b")))
  (let [n (alength b)]
    (when (or (neg? off) (neg? len) (> (+ off len) n))
      (throw (IndexOutOfBoundsException.
              (str "Range [" off ", " off " + " len ") out of bounds for length " n))))))

(defn- digest-output-write-window! [self b off len]
  (let [out (tget self :out)]
    (when (nil? out)
      (throw (NullPointerException.
              "Cannot invoke \"java.io.OutputStream.write(byte[], int, int)\" because \"this.out\" is null")))
    ;; Check the window before delegating so a native Jolt stream's raw
    ;; RuntimeExceptions are reported as the JDK's IndexOutOfBoundsException.
    (check-window b off len)
    (.write out b off len)
    (when (tget self :on)
      (digest-window! (tget self :digest) b off len)))
  nil)

(defn- digest-output-write! [self x more]
  (cond
    (number? x)
    (do
      (let [out (tget self :out)]
        (when (nil? out)
          (throw (NullPointerException.
                  "Cannot invoke \"java.io.OutputStream.write(int)\" because \"this.out\" is null")))
        (.write out x))
      (when (tget self :on)
        (digest-byte! (tget self :digest) x))
      nil)

    (empty? more)
    (do
      (when (nil? x) (throw (null-array-npe "b")))
      (digest-output-write-window! self x 0 (alength x)))

    (= 2 (count more))
    (digest-output-write-window! self x (first more) (second more))

    :else
    (throw (IllegalArgumentException. "OutputStream/write: unsupported argument"))))

(defn- digest-output-close! [self]
  (when-not (tget self :closed)
    (tput! self :closed true)
    (let [out (tget self :out)
          flush-error (try (.flush out) nil (catch Throwable t t))
          close-error (try (.close out) nil (catch Throwable t t))]
      ;; FilterOutputStream.close flushes and closes even when the flush
      ;; failed, and lets a close failure win over a flush failure.
      (cond close-error (throw close-error)
            flush-error (throw flush-error))))
  nil)

(defn- digest-output-to-string [self]
  (let [d (tget self :digest)]
    (when (nil? d)
      (throw (NullPointerException.
              "Cannot invoke \"java.security.MessageDigest.toString()\" because \"this.digest\" is null")))
    (str "[Digest Output Stream] " (.toString d))))

(defn- digest-input-read-one! [self]
  (let [b (.read (tget self :in))]
    (when (and (tget self :on) (not= -1 b))
      (digest-byte! (tget self :digest) b))
    b))

(defn- digest-input-read-window! [self b off len]
  (let [in (tget self :in)]
    (when (nil? in)
      (throw (NullPointerException.
              "Cannot invoke \"java.io.InputStream.read(byte[], int, int)\" because \"this.in\" is null")))
    (check-window b off len)
    (let [n (.read in b off len)]
      (when (and (tget self :on) (not= -1 n))
        (digest-window! (tget self :digest) b off n))
      n)))

(defn- digest-input-read! [self args]
  (case (count args)
    0 (digest-input-read-one! self)
    1 (let [b (first args)]
        (when (nil? b) (throw (null-array-npe "b")))
        (digest-input-read-window! self b 0 (alength b)))
    3 (digest-input-read-window! self (first args) (second args) (nth args 2))
    (throw (IllegalArgumentException. "InputStream/read: unsupported argument"))))

(defn- digest-input-read-all-bytes [self]
  (let [out (ByteArrayOutputStream.)
        buf (byte-array 8192)]
    (loop []
      (let [n (digest-input-read-window! self buf 0 8192)]
        (if (= -1 n)
          (.toByteArray out)
          (do (when (pos? n) (.write out buf 0 n))
              (recur)))))))

(defn- digest-input-read-n-bytes-1 [self len]
  (when (neg? len)
    (throw (IllegalArgumentException. "len < 0")))
  (if (zero? len)
    (byte-array 0)
    (let [out (ByteArrayOutputStream.)
          buf (byte-array 8192)]
      (loop [remaining len]
        (if (<= remaining 0)
          (.toByteArray out)
          (let [n (digest-input-read-window! self buf 0 (int (min remaining 8192)))]
            (if (= -1 n)
              (.toByteArray out)
              (do (when (pos? n) (.write out buf 0 n))
                  (recur (- remaining (max 0 n)))))))))))

(defn- digest-input-read-n-bytes-3 [self b off len]
  (check-window b off len)
  (loop [got 0]
    (if (>= got len)
      got
      (let [n (digest-input-read-window! self b (+ off got) (- len got))]
        (if (= -1 n)
          got
          (recur (+ got n)))))))

(defn- digest-input-read-n-bytes [self args]
  (case (count args)
    1 (digest-input-read-n-bytes-1 self (first args))
    3 (digest-input-read-n-bytes-3 self (first args) (second args) (nth args 2))
    (throw (IllegalArgumentException. "readNBytes: unsupported argument"))))

(defn- digest-input-transfer-to [self out]
  (when (nil? out) (throw (NullPointerException. "out")))
  (let [buf (byte-array 8192)]
    (loop [total 0]
      (let [n (digest-input-read-window! self buf 0 8192)]
        (if (= -1 n)
          total
          (do (when (pos? n) (.write out buf 0 n))
              (recur (+ total n))))))))

(defn- digest-input-skip! [self n]
  (.skip (tget self :in) n))

(defn- digest-input-skip-n-bytes! [self n]
  (loop [remaining n]
    (when (pos? remaining)
      (let [skipped (digest-input-skip! self remaining)]
        (cond
          (and (pos? skipped) (<= skipped remaining))
          (recur (- remaining skipped))

          (zero? skipped)
          (let [b (digest-input-read-one! self)]
            (if (= -1 b)
              (throw (EOFException.))
              (recur (dec remaining))))

          :else
          (throw (IOException. "Unable to skip exactly"))))))
  nil)

(defn- digest-input-to-string [self]
  (let [d (tget self :digest)]
    (when (nil? d)
      (throw (NullPointerException.
              "Cannot invoke \"java.security.MessageDigest.toString()\" because \"this.digest\" is null")))
    (str "[Digest Input Stream] " (.toString d))))

(defn- install-digest-output-stream! []
  (doseq [nm ["DigestOutputStream" "java.security.DigestOutputStream"]]
    (__register-class-ctor! nm
      (fn [stream digest]
        (doto (tt :jolt.crypto/digest-out)
          (tput! :jolt/out-stream true)
          (tput! :out stream)
          (tput! :digest digest)
          (tput! :on true)
          (tput! :closed false)))))
  (__register-class-methods! :jolt.crypto/digest-out
    {"write" (fn [self x & more] (digest-output-write! self x more))
     "flush" (fn [self] (.flush (tget self :out)) nil)
     "close" digest-output-close!
     "getMessageDigest" (fn [self] (tget self :digest))
     "setMessageDigest" (fn [self digest] (tput! self :digest digest) nil)
     "on" (fn [self flag] (tput! self :on (boolean flag)) nil)
     "toString" digest-output-to-string}))

(defn- install-digest-input-stream! []
  (doseq [nm ["DigestInputStream" "java.security.DigestInputStream"]]
    (__register-class-ctor! nm
      (fn [stream digest]
        (doto (tt :jolt.crypto/digest-in)
          (tput! :jolt/in-stream true)
          (tput! :in stream)
          (tput! :digest digest)
          (tput! :on true)))))
  (__register-class-methods! :jolt.crypto/digest-in
    {"read" (fn [self & args] (digest-input-read! self args))
     "readAllBytes" digest-input-read-all-bytes
     "readNBytes" (fn [self & args] (digest-input-read-n-bytes self args))
     "transferTo" digest-input-transfer-to
     "skip" digest-input-skip!
     "skipNBytes" digest-input-skip-n-bytes!
     "available" (fn [self] (.available (tget self :in)))
     "close" (fn [self] (.close (tget self :in)) nil)
     "mark" (fn [self limit] (.mark (tget self :in) limit) nil)
     "reset" (fn [self] (.reset (tget self :in)) nil)
     "markSupported" (fn [self] (.markSupported (tget self :in)))
     "getMessageDigest" (fn [self] (tget self :digest))
     "setMessageDigest" (fn [self digest] (tput! self :digest digest) nil)
     "on" (fn [self flag] (tput! self :on (boolean flag)) nil)
     "toString" digest-input-to-string}))

(defn install!
  "Register DigestOutputStream and DigestInputStream in the host."
  []
  (jolt.host/register-class-supers!
   "java.security.DigestOutputStream" ["java.io.FilterOutputStream"])
  (jolt.host/register-class-supers!
   "java.security.DigestInputStream" ["java.io.FilterInputStream"])
  (__register-class! digest-output-stream?
                     (fn [_] "java.security.DigestOutputStream")
                     (fn [_] ["java.security.DigestOutputStream"
                              "java.io.FilterOutputStream"
                              "java.io.OutputStream"
                              "java.io.Closeable"
                              "java.io.Flushable"
                              "java.lang.AutoCloseable"]))
  (__register-class! digest-input-stream?
                     (fn [_] "java.security.DigestInputStream")
                     (fn [_] ["java.security.DigestInputStream"
                              "java.io.FilterInputStream"
                              "java.io.InputStream"
                              "java.io.Closeable"
                              "java.lang.AutoCloseable"]))
  (__register-str! digest-output-stream? digest-output-to-string)
  (__register-str! digest-input-stream? digest-input-to-string)
  (install-digest-output-stream!)
  (install-digest-input-stream!)
  nil)
