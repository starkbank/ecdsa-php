<?php

namespace EllipticCurve\Test;

use EllipticCurve\Test\TestCase;
use EllipticCurve\Ecdsa;
use EllipticCurve\PrivateKey;
use EllipticCurve\PublicKey;
use EllipticCurve\Signature;
use EllipticCurve\Math;
use EllipticCurve\CurveFp;
use EllipticCurve\Utils\Binary;
use EllipticCurve\Utils\Der;
use EllipticCurve\Utils\DerFieldType;
use EllipticCurve\Utils\File;
use EllipticCurve\Utils\Integer;
use EllipticCurve\Utils\Pem;


echo "\n\nRunning P-384 tests:";
\Test\printHeader("P-384");


class TestP384 extends TestCase
{
    private $message;
    private $privateKey;
    private $publicKey;
    private $curve;

    function __construct()
    {
        $this->message = File::read("tests/message.txt");
        $this->privateKey = PrivateKey::fromPem(File::read("tests/p384PrivateKey.pem"));
        $this->publicKey = PublicKey::fromPem(File::read("tests/p384PublicKey.pem"));
        $this->curve = CurveFp::$supportedCurves["secp384r1"];
    }

    private function signatureFile($name)
    {
        return File::read("tests/" . $name, "rb");
    }

    // S1
    public function testOpenSslSignatureDefaultHash()
    {
        $signature = Signature::fromDer($this->signatureFile("p384SignatureDer.txt"));
        \Test\assertTrue(Ecdsa::verify($this->message, $signature, $this->publicKey));
    }

    // S2
    public function testOpenSslSha512Signature()
    {
        $signature = Signature::fromDer($this->signatureFile("p384Sha512SignatureDer.txt"));
        \Test\assertTrue(Ecdsa::verify($this->message, $signature, $this->publicKey, "sha512"));
    }

    // S3
    public function testPrivateKeyPem()
    {
        $der = $this->privateKey->toDer();
        \Test\assertEqual($this->privateKey->curve->name, "secp384r1");
        \Test\assertEqual(strlen($der), 167);
        \Test\assertEqual(ord($der[0]), 0x30);
        \Test\assertEqual(ord($der[1]), 0x81);
        $again = PrivateKey::fromPem($this->privateKey->toPem());
        \Test\assertTrue($again->secret == $this->privateKey->secret);
    }

    // S4
    public function testDerivedPublicKey()
    {
        $derived = $this->privateKey->publicKey();
        \Test\assertTrue($derived->point->x == $this->publicKey->point->x);
        \Test\assertTrue($derived->point->y == $this->publicKey->point->y);
    }

    // S5
    public function testRoundTrip()
    {
        $signature = Ecdsa::sign($this->message, $this->privateKey);
        \Test\assertTrue(Ecdsa::verify($this->message, $signature, $this->publicKey));
        \Test\assertFalse(Ecdsa::verify(substr($this->message, 0, -1) . "x", $signature, $this->publicKey));
        \Test\assertTrue($signature->s <= gmp_div_q($this->curve->N, 2));
    }

    // S6
    public function testDefaultIsSha384()
    {
        $signature = Ecdsa::sign($this->message, $this->privateKey);
        \Test\assertTrue(Ecdsa::verify($this->message, $signature, $this->publicKey, "sha384"));
        \Test\assertFalse(Ecdsa::verify($this->message, $signature, $this->publicKey, "sha256"));
    }

    // S7
    public function testExplicitSha256()
    {
        $signature = Ecdsa::sign($this->message, $this->privateKey, "sha256");
        \Test\assertTrue(Ecdsa::verify($this->message, $signature, $this->publicKey, "sha256"));
    }

    // S8
    public function testRfc6979A26()
    {
        $privateKey = new PrivateKey($this->curve, gmp_init("0x6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D896D5724E4C70A825F872C9EA60D2EDF5"));
        $point = $privateKey->publicKey()->point;
        \Test\assertTrue($point->x == gmp_init("0xEC3A4E415B4E19A4568618029F427FA5DA9A8BC4AE92E02E06AAE5286B300C64DEF8F0EA9055866064A254515480BC13"));
        \Test\assertTrue($point->y == gmp_init("0x8015D9B72D7D57244EA8EF9AC0C621896708A59367F9DFB9F54CA84B3F1C9DB1288B231C3AE0D4FE7344FD2533264720"));
        $vectors = array(
            "sample" => array(
                "0x94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C81A648152E44ACF96E36DD1E80FABE46",
                "0x99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94FA329C145786E679E7B82C71A38628AC8"
            ),
            "test" => array(
                "0x8203B63D3C853E8D77227FB377BCF7B7B772E97892A80F36AB775D509D7A5FEB0542A7F0812998DA8F1DD3CA3CF023DB",
                "0xDDD0760448D42D8A43AF45AF836FCE4DE8BE06B485E9B61B827C2F13173923E06A739F040649A667BF3B828246BAA5A5"
            ),
        );
        foreach ($vectors as $message => $rs) {
            $r = gmp_init($rs[0]);
            $s = gmp_init($rs[1]);
            \Test\assertTrue(Ecdsa::verify($message, new Signature($r, $s), $privateKey->publicKey(), "sha384"));
            \Test\assertFalse(Ecdsa::verify($message, new Signature($r, $s + 1), $privateKey->publicKey(), "sha384"));
        }
    }

    // S9
    public function testCompressedKey()
    {
        $recovered = PublicKey::fromCompressed($this->publicKey->toCompressed(), $this->curve);
        \Test\assertTrue($recovered->point->x == $this->publicKey->point->x);
        \Test\assertTrue($recovered->point->y == $this->publicKey->point->y);
    }

    // S10
    public function testCrossCurveVerifyReturnsFalse()
    {
        $p384Signature = Signature::fromDer($this->signatureFile("p384SignatureDer.txt"));
        $k1PublicKey = PublicKey::fromPem(File::read("tests/publicKey.pem"));
        \Test\assertFalse(Ecdsa::verify($this->message, $p384Signature, $k1PublicKey));

        $k1Signature = Signature::fromDer($this->signatureFile("signatureDer.txt"));
        \Test\assertFalse(Ecdsa::verify($this->message, $k1Signature, $this->publicKey));

        $p256Signature = Signature::fromDer($this->signatureFile("p256SignatureDer.txt"));
        \Test\assertFalse(Ecdsa::verify($this->message, $p256Signature, $this->publicKey));
    }

    // S11
    public function testOutOfRange()
    {
        $n = $this->curve->N;
        $one = gmp_init(1);
        $zero = gmp_init(0);
        \Test\assertFalse(Ecdsa::verify($this->message, new Signature($zero, $one), $this->publicKey));
        \Test\assertFalse(Ecdsa::verify($this->message, new Signature($one, $zero), $this->publicKey));
        \Test\assertFalse(Ecdsa::verify($this->message, new Signature($n, $one), $this->publicKey));
        \Test\assertFalse(Ecdsa::verify($this->message, new Signature($one, $n), $this->publicKey));
    }

    // S12
    public function testInvalidPoints()
    {
        $curve = $this->curve;
        $hexLength = gmp_intval(2 * $curve->length());
        $badY = str_pad(Binary::hexFromInt($curve->G->y + 1), $hexLength, "0", STR_PAD_LEFT);
        $gx = str_pad(Binary::hexFromInt($curve->G->x), $hexLength, "0", STR_PAD_LEFT);
        \Test\assertThrows(function () use ($curve, $gx, $badY) {
            PublicKey::fromString($gx . $badY, $curve);
        }, "is not valid for curve");

        $pem = Pem::create(
            Binary::base64FromByteString(Binary::byteStringFromHex(Der::encodeConstructed(
                Der::encodeConstructed(
                    Der::encodePrimitive(DerFieldType::$object, array(1, 2, 840, 10045, 2, 1)),
                    Der::encodePrimitive(DerFieldType::$object, array(1, 3, 132, 0, 10))
                ),
                Der::encodePrimitive(DerFieldType::$bitString, $this->publicKey->toString(true))
            ))),
            "-----BEGIN PUBLIC KEY-----\n{content}\n-----END PUBLIC KEY-----\n"
        );
        \Test\assertThrows(function () use ($pem) {
            PublicKey::fromPem($pem);
        }, "is not valid for curve");
    }

    // S13
    public function testDerLengthClasses()
    {
        $names = array("p384SignatureDer.txt", "p384SignatureDer101.txt", "p384SignatureDer102.txt", "p384SignatureDer103.txt");
        foreach ($names as $name) {
            $der = $this->signatureFile($name);
            $signature = Signature::fromDer($der);
            \Test\assertTrue(Ecdsa::verify($this->message, $signature, $this->publicKey));
            \Test\assertTrue($signature->toDer() === $der);
        }
    }

    // Malformed P-384 input is refused with an exception, never accepted or turned into a PHP error.
    public function testMalformedInput()
    {
        $signatureDer = $this->signatureFile("p384SignatureDer.txt");
        $privateDer = $this->privateKey->toDer();
        $publicDer = $this->publicKey->toDer();
        $cases = array(
            "empty signature" => function () { Signature::fromDer(""); },
            "truncated signature" => function () use ($signatureDer) { Signature::fromDer(substr($signatureDer, 0, 60)); },
            "signature with a trailing byte" => function () use ($signatureDer) { Signature::fromDer($signatureDer . "\x00"); },
            "signature that is not base64" => function () { Signature::fromBase64("not base64 !!"); },
            "truncated private key DER" => function () use ($privateDer) { PrivateKey::fromDer(substr($privateDer, 0, 100)); },
            "private key PEM without its body" => function () { PrivateKey::fromPem("-----BEGIN EC PRIVATE KEY-----\n-----END EC PRIVATE KEY-----\n"); },
            "truncated public key DER" => function () use ($publicDer) { PublicKey::fromDer(substr($publicDer, 0, 80)); },
            "public key string of the wrong width" => function () { PublicKey::fromString(str_repeat("ab", 47), CurveFp::$supportedCurves["secp384r1"]); },
        );
        foreach ($cases as $name => $case) {
            echo "\n      " . $name . ":";
            \Test\assertThrows(function () use ($case) {
                try {
                    $case();
                } catch (\Error $error) {
                    // A PHP error is a crash for the caller; report it as a failed case, not a refusal.
                    echo "\n      FAIL: PHP error " . get_class($error) . ": " . $error->getMessage();
                    global $currentTestFailed;
                    $currentTestFailed = true;
                    throw new \Exception("php error");
                }
            });
        }
    }

    // S15
    public function testExistingCurvesKeepSha256Default()
    {
        foreach (array("secp256k1", "prime256v1") as $name) {
            $privateKey = new PrivateKey(CurveFp::$supportedCurves[$name]);
            $signature = Ecdsa::sign($this->message, $privateKey);
            \Test\assertTrue(Ecdsa::verify($this->message, $signature, $privateKey->publicKey(), "sha256"));
            \Test\assertFalse(Ecdsa::verify($this->message, $signature, $privateKey->publicKey(), "sha384"));
        }
    }

    // S16
    public function testNonceAndKeyWidth()
    {
        $curve = $this->curve;
        $z = Binary::numberFromByteString(hash("sha384", $this->message, true), $curve->nBitLength);
        $wide = true;
        for ($i = 0; $i < 16; $i++) {
            $signature = Ecdsa::sign($this->message, $this->privateKey);
            $k = Integer::modulo(
                Math::inv($signature->s, $curve->N) * ($z + $signature->r * $this->privateKey->secret),
                $curve->N
            );
            $bits = min(Integer::bitLength($k), Integer::bitLength($curve->N - $k));
            $wide = $wide && $bits >= 320;
        }
        \Test\assertTrue($wide, "nonce narrower than 320 bits");

        $wideKey = false;
        for ($i = 0; $i < 16; $i++) {
            $wideKey = $wideKey || Integer::bitLength((new PrivateKey($curve))->secret) > 256;
        }
        \Test\assertTrue($wideKey, "no generated secret wider than 256 bits");
    }

    // S17
    public function testHedged()
    {
        $first = Ecdsa::sign($this->message, $this->privateKey);
        $second = Ecdsa::sign($this->message, $this->privateKey);
        \Test\assertTrue($first->r != $second->r or $first->s != $second->s);
    }

    // S18
    public function testLookup()
    {
        $curve = CurveFp::getByOid(array(1, 3, 132, 0, 34));
        \Test\assertEqual($curve->name, "secp384r1");
        \Test\assertEqual($curve->nistName, "P-384");
        \Test\assertTrue($curve === CurveFp::$supportedCurves["secp384r1"]);
    }

    // S19
    public function testPrime256v1()
    {
        $privateKey = PrivateKey::fromPem(File::read("tests/p256PrivateKey.pem"));
        $publicKey = PublicKey::fromPem(File::read("tests/p256PublicKey.pem"));
        \Test\assertEqual($privateKey->curve->name, "prime256v1");
        \Test\assertTrue($privateKey->publicKey()->point->x == $publicKey->point->x);
        \Test\assertTrue($privateKey->publicKey()->point->y == $publicKey->point->y);
        $signature = Signature::fromDer($this->signatureFile("p256SignatureDer.txt"));
        \Test\assertTrue(Ecdsa::verify($this->message, $signature, $publicKey));
        $again = PrivateKey::fromPem($privateKey->toPem());
        \Test\assertTrue($again->secret == $privateKey->secret);
        $fresh = new PrivateKey(CurveFp::$supportedCurves["prime256v1"]);
        \Test\assertTrue(Ecdsa::verify($this->message, Ecdsa::sign($this->message, $fresh), $fresh->publicKey()));
    }

    // S20a
    public function testFreshCurveWithSecp384r1OidDefaultsToSha384()
    {
        $builtIn = $this->curve;
        $fresh = new CurveFp(
            "0x" . gmp_strval($builtIn->A, 16),
            "0x" . gmp_strval($builtIn->B, 16),
            "0x" . gmp_strval($builtIn->P, 16),
            "0x" . gmp_strval($builtIn->N, 16),
            $builtIn->G->x,
            $builtIn->G->y,
            "secp384r1",
            array(1, 3, 132, 0, 34)
        );
        \Test\assertTrue($fresh !== $builtIn);
        $privateKey = new PrivateKey($fresh, $this->privateKey->secret);
        $signature = Ecdsa::sign($this->message, $privateKey);
        \Test\assertTrue(Ecdsa::verify($this->message, $signature, $privateKey->publicKey(), "sha384"));
        \Test\assertFalse(Ecdsa::verify($this->message, $signature, $privateKey->publicKey(), "sha256"));
        \Test\assertTrue(Ecdsa::verify($this->message, $signature, $privateKey->publicKey()));
    }

    // S20b
    public function testCurveWithoutOidKeepsSha256()
    {
        $k1 = CurveFp::$supportedCurves["secp256k1"];
        $noOid = new CurveFp(
            "0x" . gmp_strval($k1->A, 16),
            "0x" . gmp_strval($k1->B, 16),
            "0x" . gmp_strval($k1->P, 16),
            "0x" . gmp_strval($k1->N, 16),
            $k1->G->x,
            $k1->G->y,
            "noOid",
            null
        );
        $privateKey = new PrivateKey($noOid);
        $signature = Ecdsa::sign($this->message, $privateKey);
        \Test\assertTrue(Ecdsa::verify($this->message, $signature, $privateKey->publicKey()));
        \Test\assertTrue(Ecdsa::verify($this->message, $signature, $privateKey->publicKey(), "sha256"));
    }
}


$tests = new TestP384();
$tests->run();
