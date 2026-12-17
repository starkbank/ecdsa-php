<?php

/**
 *
 * Elliptic Curve Equation
 *
 * y^2 = x^3 + A*x + B (mod P)
 */

namespace EllipticCurve;

use Exception;
use EllipticCurve\Utils\Binary;
use EllipticCurve\Utils\Integer;


class CurveFp
{
    public $A, $B, $P, $N, $G, $name, $nistName, $oid, $nBitLength, $glvParams;
    const SECP384R1_OID = array(1, 3, 132, 0, 34);
    public $_generatorTable = null;

    function __construct($A, $B, $P, $N, $Gx, $Gy, $name, $oid, $nistName=null, $glvParams=null)
    {
        $this->A = gmp_init($A);
        $this->B = gmp_init($B);
        $this->P = gmp_init($P);
        $this->N = gmp_init($N);
        $this->G = new Point($Gx, $Gy);
        $this->name = $name;
        $this->nistName = $nistName;
        $this->oid = $oid;
        $this->nBitLength = Integer::bitLength($this->N);
        // GLV endomorphism parameters (only for curves that support one,
        // e.g. secp256k1). null means no endomorphism; fall back to Shamir+JSF.
        $this->glvParams = $glvParams;
    }

    /**
    Verify if the point `p` is on the curve

    ## Parameters:
        - p: Point p = Point(x, y)

    ## Return: [boolean]
     */
    function contains($p)
    {
        if (!(($p->x >= 0) and ($p->x <= $this->P - 1)))
            return false;
        if (!(($p->y >= 0) and ($p->y <= $this->P - 1)))
            return false;
        if (Integer::modulo($p->y**2 - ($p->x**3 + $this->A * $p->x + $this->B), $this->P) != 0)
            return false;
        return true;
    }

    function length()
    {
        return gmp_div_q(1 + strlen(Binary::hexFromInt($this->N)), 2);
    }

    function oidString()
    {
        return join(".", $this->oid);
    }

    function y($x, $isEven)
    {
        $ySquared = gmp_mod(gmp_add(gmp_add(gmp_powm($x, 3, $this->P), gmp_mul($this->A, $x)), $this->B), $this->P);
        $y = Math::modularSquareRoot($ySquared, $this->P);

        if ($isEven != (gmp_intval(gmp_mod($y, 2)) == 0))
        {
            $y = gmp_sub($this->P, $y);
        }
        return $y;
    }

    public static $supportedCurves = [];
    public static $_curvesByOid = [];

    public static function add($curve)
    {
        self::$supportedCurves[$curve->name] = $curve;
        self::$_curvesByOid[$curve->oidString()] = $curve;
    }

    public static function getByOid($oid)
    {
        $oidString = join(".", $oid);

        if (!array_key_exists($oidString, CurveFp::$_curvesByOid)) {
            $supportedCurvesNames = [];
            foreach (CurveFp::$supportedCurves as $curve) {
                $supportedCurvesNames[] = $curve->name;
            }
            throw new Exception(
                sprintf("Unknown curve with oid %s; The following are registered: %s",
                    $oidString, join(", ", $supportedCurvesNames))
            );
        }
        return CurveFp::$_curvesByOid[$oidString];
    }
}

// Backward compatibility
class Curve extends CurveFp {}


$secp256k1 = new CurveFp(
    "0x0000000000000000000000000000000000000000000000000000000000000000",
    "0x0000000000000000000000000000000000000000000000000000000000000007",
    "0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f",
    "0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
    "0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
    "0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8",
    "secp256k1",
    array(1, 3, 132, 0, 10),
    null,
    // GLV endomorphism phi((x,y)) = (beta*x, y), equivalent to lambda*P.
    // Basis vectors from Gauss reduction; used to split a 256-bit scalar k
    // into two ~128-bit scalars (k1, k2) with k == k1 + k2*lambda (mod N).
    array(
        "beta"   => gmp_init("0x7ae96a2b657c07106e64479eac3434e99cf0497512f58995c1396c28719501ee"),
        "lambda" => gmp_init("0x5363ad4cc05c30e0a5261c028812645a122e22ea20816678df02967c1b23bd72"),
        "a1"     => gmp_init("0x3086d221a7d46bcde86c90e49284eb15"),
        "b1"     => gmp_init("-0xe4437ed6010e88286f547fa90abfe4c3"),
        "a2"     => gmp_init("0x114ca50f7a8e2f3f657c1108d9d44cfd8"),
        "b2"     => gmp_init("0x3086d221a7d46bcde86c90e49284eb15"),
    )
);
CurveFp::add($secp256k1);


$prime256v1 = new CurveFp(
    "0xffffffff00000001000000000000000000000000fffffffffffffffffffffffc",
    "0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b",
    "0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
    "0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
    "0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
    "0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
    "prime256v1",
    array(1, 2, 840, 10045, 3, 1, 7),
    "P-256"
);
CurveFp::add($prime256v1);


$secp384r1 = new CurveFp(
    "0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000fffffffc",
    "0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef",
    "0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
    "0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
    "0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7",
    "0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f",
    "secp384r1",
    CurveFp::SECP384R1_OID,
    "P-384"
);
CurveFp::add($secp384r1);
