package mpdh

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
)

func Generate(pubKeyFile, chuckShareFile, aliceShareFile string) error {
	curve := elliptic.P256()

	// Generate Alice's share (a1)
	a1, err := rand.Int(rand.Reader, curve.Params().N)
	if err != nil {
		return err
	}

	// Generate Chuck's share (a2)
	a2, err := rand.Int(rand.Reader, curve.Params().N)
	if err != nil {
		return err
	}

	// Compute Public Key P = (a1 + a2) * G
	sum := new(big.Int).Add(a1, a2)
	sum.Mod(sum, curve.Params().N)

	x, y := curve.ScalarBaseMult(sum.Bytes())
	pubKey := &ecdsa.PublicKey{
		Curve: curve,
		X:     x,
		Y:     y,
	}

	// Save Public Key
	if err := savePublicKey(pubKeyFile, pubKey); err != nil {
		return fmt.Errorf("error saving public key: %v", err)
	}

	// Save Chuck's share (a2)
	if err := saveScalar(chuckShareFile, a2); err != nil {
		return fmt.Errorf("error saving Chuck's share: %v", err)
	}

	// Save Alice's share (a1)
	if err := saveScalar(aliceShareFile, a1); err != nil {
		return fmt.Errorf("error saving Alice's share: %v", err)
	}

	fmt.Println("Key generation complete.")
	return nil
}

func Send(pubKeyInputFile, ephemeralPubKeyOutputFile string) error {
	// Read Destination Public Key
	destPubKey, err := loadPublicKey(pubKeyInputFile)
	if err != nil {
		return fmt.Errorf("error loading public key: %v", err)
	}

	curve := elliptic.P256()

	// Generate Ephemeral Key Pair (b, bG)
	b, x, y, err := elliptic.GenerateKey(curve, rand.Reader)
	if err != nil {
		return err
	}
	ephemeralPubKey := &ecdsa.PublicKey{
		Curve: curve,
		X:     x,
		Y:     y,
	}

	// Compute Shared Secret S = b * DestPubKey
	sx, sy := curve.ScalarMult(destPubKey.X, destPubKey.Y, b)
	if sx == nil || sy == nil {
		return fmt.Errorf("error computing shared secret")
	}

	// Save Ephemeral Public Key
	if err := savePublicKey(ephemeralPubKeyOutputFile, ephemeralPubKey); err != nil {
		return fmt.Errorf("error saving ephemeral public key: %v", err)
	}

	fmt.Printf("Sender Shared Secret (x-coord): %x\n", sx.Bytes())
	return nil
}

func RecoverSecret(ephemeralPubKeyInputFile, chuckShareFile, aliceShareFile, outputSecretFile string) error {
	// Load inputs
	ephemeralPubKey, err := loadPublicKey(ephemeralPubKeyInputFile)
	if err != nil {
		return fmt.Errorf("error loading ephemeral public key: %v", err)
	}

	a2, err := loadScalar(chuckShareFile)
	if err != nil {
		return fmt.Errorf("error loading Chuck's share: %v", err)
	}

	a1, err := loadScalar(aliceShareFile)
	if err != nil {
		return fmt.Errorf("error loading Alice's share: %v", err)
	}

	curve := elliptic.P256()

	// Compute Partial 1: P_recipient = a1 * (bG)
	rx1, ry1 := curve.ScalarMult(ephemeralPubKey.X, ephemeralPubKey.Y, a1.Bytes())

	// Compute Partial 2: P_cloud = a2 * (bG)
	rx2, ry2 := curve.ScalarMult(ephemeralPubKey.X, ephemeralPubKey.Y, a2.Bytes())

	// Recover Secret: S = P_recipient + P_cloud
	sx, sy := curve.Add(rx1, ry1, rx2, ry2)

	// Verify: S_check = (a1 + a2) * (bG)
	sum := new(big.Int).Add(a1, a2)
	sum.Mod(sum, curve.Params().N)
	checkX, checkY := curve.ScalarMult(ephemeralPubKey.X, ephemeralPubKey.Y, sum.Bytes())

	if sx.Cmp(checkX) != 0 || sy.Cmp(checkY) != 0 {
		return fmt.Errorf("recovered secret does not match direct computation")
	} else {
		fmt.Println("Verification successful: Recovered secret matches direct computation.")
	}

	// Save Recovered Secret (x-coord)
	if err := os.WriteFile(outputSecretFile, []byte(hex.EncodeToString(sx.Bytes())), 0644); err != nil {
		return fmt.Errorf("error saving recovered secret: %v", err)
	}

	fmt.Printf("Recovered Shared Secret (x-coord): %x\n", sx.Bytes())
	return nil
}

// Helper functions

func savePublicKey(filename string, key *ecdsa.PublicKey) error {
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return err
	}
	block := &pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: der,
	}
	file, err := os.Create(filename)
	if err != nil {
		return err
	}
	defer file.Close()
	return pem.Encode(file, block)
}

func loadPublicKey(filename string) (*ecdsa.PublicKey, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("failed to parse PEM block containing the key")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	return pub.(*ecdsa.PublicKey), nil
}

func saveScalar(filename string, scalar *big.Int) error {
	return os.WriteFile(filename, []byte(hex.EncodeToString(scalar.Bytes())), 0644)
}

func loadScalar(filename string) (*big.Int, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, err
	}
	bytes, err := hex.DecodeString(string(data))
	if err != nil {
		return nil, err
	}
	return new(big.Int).SetBytes(bytes), nil
}
