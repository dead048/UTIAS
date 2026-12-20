import ts from "typescript-eslint";
export default [
  {
    files: ["**/*.tsx", "**/*.ts"],
    languageOptions: { parser: ts.parser },
    rules: {
      "no-dupe-keys": "error",
      "no-unreachable": "error",
      "no-constant-condition": "error",
      "no-self-assign": "error",
      "no-debugger": "error",
    },
  },
];
