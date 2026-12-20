// Shared bits for build.js and decrypt.js.
const readline = require("readline");

const ITERATIONS = 600000;

// Prompts on the terminal without echoing what's typed.
function askPassword(question) {
  return new Promise(resolve => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout, terminal: true });
    rl._writeToOutput = s => { if (s.includes(question)) process.stdout.write(s); };
    rl.question(question, answer => {
      rl.close();
      process.stdout.write("\n");
      resolve(answer);
    });
  });
}

module.exports = { askPassword, ITERATIONS };
