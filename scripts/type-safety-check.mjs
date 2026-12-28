import { readdir } from "node:fs/promises";
import path from "node:path";
import process from "node:process";
import ts from "typescript";

const projectRoot = process.cwd();
const sourceRoots = ["src", "test"];

async function collectTypeScriptFiles(directory) {
  const absoluteDirectory = path.join(projectRoot, directory);
  let entries;
  try {
    entries = await readdir(absoluteDirectory, { withFileTypes: true });
  } catch (error) {
    if (error && typeof error === "object" && "code" in error && error.code === "ENOENT") {
      return [];
    }
    throw error;
  }

  const files = [];
  for (const entry of entries) {
    const relativePath = path.join(directory, entry.name);
    if (entry.isDirectory()) {
      files.push(...await collectTypeScriptFiles(relativePath));
    } else if (entry.isFile() && /\.tsx?$/.test(entry.name)) {
      files.push(path.join(projectRoot, relativePath));
    }
  }
  return files;
}

function containsAnyType(type, checker, seen = new Set(), depth = 0) {
  if (!type || depth > 12 || seen.has(type)) return false;
  seen.add(type);

  if ((type.flags & ts.TypeFlags.Any) !== 0) return true;

  if ((type.flags & (ts.TypeFlags.Union | ts.TypeFlags.Intersection)) !== 0) {
    for (const member of type.types) {
      if (containsAnyType(member, checker, seen, depth + 1)) return true;
    }
  }

  const aliasArguments = type.aliasTypeArguments ?? [];
  for (const argument of aliasArguments) {
    if (containsAnyType(argument, checker, seen, depth + 1)) return true;
  }

  if (
    (type.flags & ts.TypeFlags.Object) !== 0 &&
    (type.objectFlags & ts.ObjectFlags.Reference) !== 0
  ) {
    const typeArguments = checker.getTypeArguments(type);
    for (const argument of typeArguments) {
      if (containsAnyType(argument, checker, seen, depth + 1)) return true;
    }
  }

  for (const signature of type.getCallSignatures()) {
    if (containsAnyType(signature.getReturnType(), checker, seen, depth + 1)) return true;
  }

  for (const signature of type.getConstructSignatures()) {
    if (containsAnyType(signature.getReturnType(), checker, seen, depth + 1)) return true;
  }

  return false;
}

const files = [];
for (const root of sourceRoots) {
  files.push(...await collectTypeScriptFiles(root));
}

if (files.length === 0) {
  process.stderr.write("Type-safety check found no TypeScript files under src/ or test/.\n");
  process.exit(1);
}

const configPath = path.join(projectRoot, "tsconfig.typecheck.json");
const configRead = ts.readConfigFile(configPath, ts.sys.readFile);
if (configRead.error) {
  process.stderr.write(ts.flattenDiagnosticMessageText(configRead.error.messageText, "\n") + "\n");
  process.exit(1);
}

const parsedConfig = ts.parseJsonConfigFileContent(configRead.config, ts.sys, projectRoot);
const compilerOptions = {
  ...parsedConfig.options,
  rootDir: projectRoot,
  noEmit: true,
  strict: true,
  noImplicitAny: true
};

const program = ts.createProgram({ rootNames: files, options: compilerOptions });
const checker = program.getTypeChecker();
const errors = [];
const reported = new Set();

function report(sourceFile, node, message) {
  const position = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile));
  const location = path.relative(projectRoot, sourceFile.fileName) + ":" + (position.line + 1) + ":" + (position.character + 1);
  const key = location + ":" + message;
  if (reported.has(key)) return;
  reported.add(key);
  errors.push(location + " " + message);
}

function checkInferredType(sourceFile, node, type, description) {
  if (containsAnyType(type, checker)) {
    report(sourceFile, node, description + " resolves to any; add a concrete type or use unknown and narrow it.");
  }
}

for (const sourceFile of program.getSourceFiles()) {
  if (!files.includes(path.resolve(sourceFile.fileName))) continue;

  function visit(node) {
    if (node.kind === ts.SyntaxKind.AnyKeyword) {
      report(sourceFile, node, "explicit any is forbidden; use a concrete type or unknown and narrow it.");
    }

    if (ts.isVariableDeclaration(node) && !node.type) {
      checkInferredType(sourceFile, node.name, checker.getTypeAtLocation(node.name), "variable type");
    } else if (ts.isParameter(node) && !node.type) {
      checkInferredType(sourceFile, node.name, checker.getTypeAtLocation(node.name), "parameter type");
    } else if (ts.isPropertyDeclaration(node) && !node.type) {
      checkInferredType(sourceFile, node.name, checker.getTypeAtLocation(node.name), "property type");
    } else if (ts.isPropertyAssignment(node)) {
      checkInferredType(sourceFile, node.initializer, checker.getTypeAtLocation(node.initializer), "inferred property value");
    } else if (ts.isBindingElement(node) && !node.type) {
      checkInferredType(sourceFile, node.name, checker.getTypeAtLocation(node.name), "destructured binding type");
    } else if (ts.isTypeAliasDeclaration(node)) {
      checkInferredType(sourceFile, node.name, checker.getTypeAtLocation(node.name), "type alias");
    }

    if (ts.isFunctionLike(node) && !node.type) {
      const signature = checker.getSignatureFromDeclaration(node);
      if (signature) {
        checkInferredType(sourceFile, node, signature.getReturnType(), "inferred function return type");
      }
    }

    ts.forEachChild(node, visit);
  }

  visit(sourceFile);
}

if (errors.length > 0) {
  process.stderr.write("Strong typing policy failed:\n");
  for (const error of errors.sort()) process.stderr.write("  " + error + "\n");
  process.exit(1);
}

process.stdout.write("Strong typing policy passed for " + files.length + " TypeScript files (src/ and test/).\n");
