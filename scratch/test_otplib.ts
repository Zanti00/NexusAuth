import { verify, generateSecret } from 'otplib';

const secret = generateSecret();
const token = '123456';

async function test() {
  try {
    const result = await verify({
      token,
      secret,
      epochTolerance: 30
    });
    console.log('Result:', result);
    console.log('Type of result:', typeof result);
  } catch (err) {
    console.error('Error:', err);
  }
}

test();
