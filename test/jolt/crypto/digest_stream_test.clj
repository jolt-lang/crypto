(ns jolt.crypto.digest-stream-test
  "java.security.DigestOutputStream / DigestInputStream, checked against what
  OpenJDK's classes do: every write/read feeds the digest, on(false) pauses it,
  and the java.io stream surface around them works unchanged."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [jolt.crypto]
            [jolt.crypto.codecs :as codecs])
  (:import [java.io ByteArrayInputStream ByteArrayOutputStream DataOutputStream
            FilterInputStream FilterOutputStream InputStream OutputStream]
           [java.security DigestInputStream DigestOutputStream MessageDigest]))

(defn- hex [data] (codecs/bytes->hex data))

(defn- sha1 [data]
  (hex (.digest (MessageDigest/getInstance "SHA-1") data)))

(defn- thrown-name [f]
  (try (f) :no-throw (catch Throwable e (.getName (class e)))))

(deftest digest-output-stream
  (testing "issue reproduction: writes reach the wrapped stream and the digest"
    (let [md (MessageDigest/getInstance "SHA-1")
          out (ByteArrayOutputStream.)]
      (with-open [o (DigestOutputStream. out md)]
        (.write o (.getBytes "abc")))
      (is (= 3 (.size out)))
      (is (= "abc" (.toString out)))
      (is (= "a9993e364706816aba3e25717850c26c9cd0d89d" (hex (.digest md))))))

  (testing "wrapped stream, digest and class identity"
    (let [md (MessageDigest/getInstance "SHA-1")
          out (ByteArrayOutputStream.)
          dos (DigestOutputStream. out md)]
      (is (identical? md (.getMessageDigest dos)))
      (is (= "java.security.DigestOutputStream" (.getName (class dos))))
      (is (instance? DigestOutputStream dos))
      (is (instance? FilterOutputStream dos))
      (is (instance? OutputStream dos))
      (is (instance? java.io.Closeable dos))
      (is (instance? java.io.Flushable dos))
      (is (instance? java.lang.AutoCloseable dos))
      (is (str/starts-with? (str dos) "[Digest Output Stream]"))
      (is (nil? (.on dos false)))
      (is (nil? (.on dos true)))))

  (testing "write overloads hash exactly the bytes written"
    (let [md (MessageDigest/getInstance "SHA-1")
          out (ByteArrayOutputStream.)
          dos (DigestOutputStream. out md)]
      ;; int writes keep the low eight bits, like OutputStream.write(int)
      (.write dos (int 0x141))
      (.write dos (int -1))
      (is (= [65 255] (mapv #(bit-and % 0xff) (seq (.toByteArray out)))))
      (is (= (sha1 (byte-array [65 -1])) (hex (.digest md))))
      (let [md2 (MessageDigest/getInstance "SHA-1")
            out2 (ByteArrayOutputStream.)
            dos2 (DigestOutputStream. out2 md2)]
        (.write dos2 (.getBytes "abcdef"))
        (.write dos2 (byte-array (concat [88 89] (.getBytes "bcd") [90])) 2 3)
        (is (= "abcdefbcd" (.toString out2)))
        (is (= (sha1 (.getBytes "abcdefbcd")) (hex (.digest md2)))))))

  (testing "on(false) pauses digesting without pausing the wrapped stream"
    (let [md (MessageDigest/getInstance "SHA-1")
          out (ByteArrayOutputStream.)
          dos (DigestOutputStream. out md)]
      (.write dos (.getBytes "a"))
      (.on dos false)
      (.write dos (.getBytes "bc"))
      (.write dos (int (int \d)))
      (is (= "abcd" (.toString out)))
      (is (= (sha1 (.getBytes "a")) (hex (.digest md))))
      (let [md2 (MessageDigest/getInstance "SHA-1")
            out2 (ByteArrayOutputStream.)
            dos2 (DigestOutputStream. out2 md2)]
        (.on dos2 false)
        (.write dos2 (.getBytes "abc"))
        (is (= "abc" (.toString out2)))
        (is (= (sha1 (byte-array 0)) (hex (.digest md2))))
        (.on dos2 true)
        (.write dos2 (.getBytes "de"))
        (is (= (sha1 (.getBytes "de")) (hex (.digest md2)))))))

  (testing "setMessageDigest replaces the digest used by later writes"
    (let [md (MessageDigest/getInstance "SHA-1")
          md2 (MessageDigest/getInstance "SHA-256")
          out (ByteArrayOutputStream.)
          dos (DigestOutputStream. out md)]
      (.write dos (.getBytes "before"))
      (.setMessageDigest dos md2)
      (is (identical? md2 (.getMessageDigest dos)))
      (.write dos (.getBytes "abc"))
      (is (= (sha1 (.getBytes "before")) (hex (.digest md))))
      (is (= (hex (.digest (MessageDigest/getInstance "SHA-256") (.getBytes "abc")))
             (hex (.digest md2))))))

  (testing "close is idempotent and leaves repeated writes to the wrapped stream"
    (let [md (MessageDigest/getInstance "SHA-1")
          out (ByteArrayOutputStream.)
          dos (DigestOutputStream. out md)]
      (.close dos)
      (.close dos)
      (.write dos (.getBytes "x"))
      (is (= 1 (.size out)))
      (is (= (sha1 (.getBytes "x")) (hex (.digest md))))))

  (testing "nil stream and nil digest fail where the JDK's do"
    (let [out (ByteArrayOutputStream.)
          dos (DigestOutputStream. out nil)]
      (is (= "java.lang.NullPointerException"
             (thrown-name #(.write dos (.getBytes "abc")))))
      ;; the bytes reached out before digest.update threw
      (is (= 3 (.size out)))
      (is (= :no-throw (thrown-name #(.on dos false))))
      (is (= :no-throw (thrown-name #(.write dos (.getBytes "def")))))
      (is (= 6 (.size out)))
      (is (= "java.lang.NullPointerException" (thrown-name #(str dos)))))
    (let [md (MessageDigest/getInstance "SHA-1")
          dos (DigestOutputStream. nil md)]
      (is (= "java.lang.NullPointerException"
             (thrown-name #(.write dos (.getBytes "abc")))))
      (is (= (sha1 (byte-array 0)) (hex (.digest md))))))

  (testing "io/copy and DataOutputStream drive the wrapper"
    (let [md (MessageDigest/getInstance "SHA-1")
          out (ByteArrayOutputStream.)
          dos (DigestOutputStream. out md)]
      (io/copy (.getBytes "abc") dos)
      (is (= "abc" (.toString out)))
      (is (= (sha1 (.getBytes "abc")) (hex (.digest md)))))
    (let [md (MessageDigest/getInstance "SHA-1")
          out (ByteArrayOutputStream.)
          dos (DigestOutputStream. out md)
          data (DataOutputStream. dos)]
      (.writeInt data 0x12345678)
      (.flush data)
      (is (= [0x12 0x34 0x56 0x78] (mapv #(bit-and % 0xff) (seq (.toByteArray out)))))
      (is (= (sha1 (byte-array [0x12 0x34 0x56 0x78])) (hex (.digest md)))))))

(deftest digest-input-stream
  (testing "wrapped stream, digest and class identity"
    (let [md (MessageDigest/getInstance "SHA-1")
          in (ByteArrayInputStream. (.getBytes "abc"))
          dis (DigestInputStream. in md)]
      (is (identical? md (.getMessageDigest dis)))
      (is (= "java.security.DigestInputStream" (.getName (class dis))))
      (is (instance? DigestInputStream dis))
      (is (instance? FilterInputStream dis))
      (is (instance? InputStream dis))
      (is (instance? java.io.Closeable dis))
      (is (instance? java.lang.AutoCloseable dis))
      (is (str/starts-with? (str dis) "[Digest Input Stream]"))
      (is (nil? (.on dis false)))
      (is (nil? (.on dis true)))))

  (testing "single-byte reads return unsigned bytes and stop at -1"
    (let [md (MessageDigest/getInstance "SHA-1")
          in (ByteArrayInputStream. (byte-array [0 1 127 128 255]))
          dis (DigestInputStream. in md)]
      (is (= [0 1 127 128 255 -1] (vec (repeatedly 6 #(.read dis)))))
      (is (= (sha1 (byte-array [0 1 127 -128 -1])) (hex (.digest md))))))

  (testing "on(false) pauses digesting without pausing reads"
    (let [md (MessageDigest/getInstance "SHA-1")
          in (ByteArrayInputStream. (.getBytes "abc"))
          dis (DigestInputStream. in md)]
      (.on dis false)
      (is (= [97 98] (vec (repeatedly 2 #(.read dis)))))
      (is (= (sha1 (byte-array 0)) (hex (.digest md))))
      (.on dis true)
      (is (= 99 (.read dis)))
      (is (= -1 (.read dis)))
      (is (= (sha1 (.getBytes "c")) (hex (.digest md))))))

  (testing "read(byte[]) and read(byte[], off, len) hash the bytes returned"
    (let [md (MessageDigest/getInstance "SHA-1")
          in (ByteArrayInputStream. (.getBytes "abcdef"))
          dis (DigestInputStream. in md)
          buf (byte-array 10)]
      (is (= 6 (.read dis buf)))
      (is (= "abcdef" (String. (byte-array (take 6 (seq buf))) "UTF-8")))
      (is (= (sha1 (.getBytes "abcdef")) (hex (.digest md))))
      (is (= -1 (.read dis buf))))
    (let [md (MessageDigest/getInstance "SHA-1")
          dis (DigestInputStream. (ByteArrayInputStream. (.getBytes "abcdef")) md)
          b (byte-array 10)]
      (is (= 4 (.read dis b 2 4)))
      (is (= "abcd" (String. (byte-array (drop 2 (take 6 (seq b)))) "UTF-8")))
      (is (= 2 (.read dis b)))
      (is (= -1 (.read dis b)))
      (is (= (sha1 (.getBytes "abcdef")) (hex (.digest md)))))
    (let [md (MessageDigest/getInstance "SHA-1")
          dis (DigestInputStream. (ByteArrayInputStream. (.getBytes "abc")) md)
          b (byte-array 3)]
      (is (= 0 (.read dis b 0 0)))
      (is (= (sha1 (byte-array 0)) (hex (.digest md))))))

  (testing "skip delegates and does not hash skipped bytes"
    (let [md (MessageDigest/getInstance "SHA-1")
          in (ByteArrayInputStream. (.getBytes "abcdef"))
          dis (DigestInputStream. in md)]
      (is (= 2 (.skip dis 2)))
      (is (= (sha1 (byte-array 0)) (hex (.digest md))))
      (is (= "cdef" (String. (.readAllBytes dis))))
      (is (= (sha1 (.getBytes "cdef")) (hex (.digest md))))
      (is (= :no-throw (thrown-name #(.skipNBytes dis 0))))
      (is (= :no-throw (thrown-name #(.skipNBytes
                                      (DigestInputStream. (ByteArrayInputStream. (.getBytes "abc"))
                                                          (MessageDigest/getInstance "SHA-1"))
                                      -1))))
      (is (= "java.io.EOFException"
             (thrown-name #(.skipNBytes
                             (DigestInputStream. (ByteArrayInputStream. (.getBytes "abc"))
                                                 (MessageDigest/getInstance "SHA-1"))
                              10))))))

  (testing "available, mark/reset and markSupported delegate to the wrapped stream"
    (let [md (MessageDigest/getInstance "SHA-1")
          in (ByteArrayInputStream. (.getBytes "abcdef"))
          dis (DigestInputStream. in md)]
      (is (= 6 (.available dis)))
      (is (true? (.markSupported dis)))
      (is (nil? (.mark dis 3)))
      (is (= 97 (.read dis)))
      (is (nil? (.reset dis)))
      (is (= 97 (.read dis)))
      (is (= (sha1 (.getBytes "aa")) (hex (.digest md))))))

  (testing "inherited InputStream reads hash what they read"
    (let [md (MessageDigest/getInstance "SHA-1")
          dis (DigestInputStream. (ByteArrayInputStream. (.getBytes "abcdef")) md)]
      (is (= "ab" (String. (.readNBytes dis 2))))
      (let [b (byte-array 5)]
        (is (= 2 (.readNBytes dis b 0 2)))
        (is (= "cd" (String. (byte-array (take 2 (seq b))) "UTF-8"))))
      (let [out (ByteArrayOutputStream.)]
        (is (= 2 (.transferTo dis out)))
        (is (= "ef" (.toString out))))
      (is (= (sha1 (.getBytes "abcdef")) (hex (.digest md)))))
    (let [md (MessageDigest/getInstance "SHA-1")
          dis (DigestInputStream. (ByteArrayInputStream. (.getBytes "abcdef")) md)]
      (is (= "abcdef" (String. (.readAllBytes dis))))
      (is (= (sha1 (.getBytes "abcdef")) (hex (.digest md))))))

  (testing "setMessageDigest replaces the digest used by later reads"
    (let [md (MessageDigest/getInstance "SHA-1")
          md2 (MessageDigest/getInstance "SHA-256")
          dis (DigestInputStream. (ByteArrayInputStream. (.getBytes "abc")) md)]
      (is (= 97 (.read dis)))
      (.setMessageDigest dis md2)
      (is (identical? md2 (.getMessageDigest dis)))
      (is (= "bc" (String. (.readAllBytes dis))))
      (is (= (sha1 (.getBytes "a")) (hex (.digest md))))
      (is (= (hex (.digest (MessageDigest/getInstance "SHA-256") (.getBytes "bc")))
             (hex (.digest md2))))))

  (testing "io/copy drives the wrapper"
    (let [md (MessageDigest/getInstance "SHA-1")
          dis (DigestInputStream. (ByteArrayInputStream. (.getBytes "abcdef")) md)
          out (ByteArrayOutputStream.)]
      (io/copy dis out)
      (is (= "abcdef" (.toString out)))
      (is (= (sha1 (.getBytes "abcdef")) (hex (.digest md))))))

  (testing "nil stream and nil digest fail where the JDK's do"
    (let [md (MessageDigest/getInstance "SHA-1")
          dis (DigestInputStream. nil md)]
      (is (= "java.lang.NullPointerException" (thrown-name #(.read dis))))
      (is (= "java.lang.NullPointerException" (thrown-name #(.read dis (byte-array 2)))))
      (is (= "java.lang.NullPointerException" (thrown-name #(.available dis))))
      (is (= "java.lang.NullPointerException" (thrown-name #(.skip dis 1))))
      (is (= "java.lang.NullPointerException" (thrown-name #(.markSupported dis))))
      (is (= "java.lang.NullPointerException" (thrown-name #(.close dis)))))
    (let [in (ByteArrayInputStream. (.getBytes "abc"))
          dis (DigestInputStream. in nil)]
      ;; in.read() advanced to 'b' (pos 2) before digest.update threw
      (is (= "java.lang.NullPointerException" (thrown-name #(.read dis))))
      (is (= 2 (.available in)))
      (is (= "java.lang.NullPointerException"
             (thrown-name #(.read dis (byte-array 2)))))
      (is (= 0 (.available in)))
      (is (= :no-throw (thrown-name #(.on dis false))))
      (is (= -1 (.read dis)))
      (is (= "java.lang.NullPointerException" (thrown-name #(str dis))))))

  (testing "invalid array windows throw the JDK's exceptions"
    (let [dis (DigestInputStream. (ByteArrayInputStream. (.getBytes "abc"))
                                  (MessageDigest/getInstance "SHA-1"))
          b (byte-array 3)]
      (is (= "java.lang.NullPointerException"
             (let [^bytes n nil] (thrown-name #(.read dis n 0 0)))))
      (is (= "java.lang.IndexOutOfBoundsException"
             (thrown-name #(.read dis b -1 2))))
      (is (= "java.lang.IndexOutOfBoundsException"
             (thrown-name #(.read dis b 1 5))))
      (is (= "java.lang.IllegalArgumentException"
             (thrown-name #(.readNBytes dis -1)))))))
