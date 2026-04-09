import { generateSecret, generateURI, verify } from "otplib";

console.log("generateSecret is a function:", typeof generateSecret === "function");
console.log("generateURI is a function:", typeof generateURI === "function");
console.log("verify is a function:", typeof verify === "function");

try {
  const secret = generateSecret();
  console.log("Secret generated:", secret);
  // Test verify with a dummy token
  const result = verify({ token: "123456", secret, epochTolerance: 30 });
  console.log("Verify result:", result);
} catch (e) {
  console.log("Error calling verify:", e.message);
}
