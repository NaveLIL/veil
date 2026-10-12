import fs from 'node:fs';
import path from 'node:path';
import ts from 'typescript';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const runtimePath = 'src/presentation/copy/runtime.ts';
const runtime = parse(runtimePath);
const runtimeKeys = new Set();
walk(runtime, node => {
  if (ts.isVariableDeclaration(node) && node.name.getText(runtime) === 'text') {
    for (const property of node.initializer.properties) runtimeKeys.add(property.name.text);
  }
});
const files = [
  'App.tsx', 'src/components/runtime/SecureRuntimeGate.tsx', 'src/components/runtime/PrivacyCurtain.tsx',
  'src/components/runtime/PublicFailureCard.tsx', 'src/components/identity/IdentityIslandSheet.tsx',
  'src/components/layout/NativeDesignTimeline.tsx', 'src/screens/OnboardingScreen.tsx',
  'src/screens/ContactSearchScreen.tsx', 'src/screens/DirectConversationScreen.tsx', 'src/screens/SettingsScreen.tsx',
  'src/presentation/account/AccountDirectory.tsx', 'src/presentation/account/AccountFrame.tsx',
  'src/presentation/account/AccountProfile.tsx', 'src/presentation/appearance/AccountAppearance.tsx',
  'src/presentation/settings/SettingsContent.tsx', 'src/interfacePreview/AppearanceSettings.tsx',
  'src/interfacePreview/Composer.tsx', 'src/interfacePreview/ConversationSurface.tsx',
  'src/interfacePreview/MessageRow.tsx', 'src/interfacePreview/MessageBody.tsx',
  'src/interfacePreview/MessageQuote.tsx', 'src/interfacePreview/MessageActionsPanel.tsx',
  'src/interfacePreview/HistorySearchPanel.tsx', 'src/interfacePreview/ProfilePanelFrame.tsx',
  'src/interfacePreview/RouteSurface.tsx', 'src/interfacePreview/VeilSheet.tsx',
  'src/components/onboarding/StartupFrame.tsx', 'src/components/onboarding/IdentityWelcomeSurface.tsx',
  'src/components/onboarding/ReadyEntrance.tsx', 'src/interfacePreview/StartupPreview.tsx',
];
const usedRuntimeKeys = new Set();
for (const file of files) {
  const ast = parse(file);
  walk(ast, node => {
    if (ts.isCallExpression(node) && node.expression.getText(ast) === 'runtimeCopy' && ts.isStringLiteral(node.arguments[0])) {
      const key = node.arguments[0].text;
      if (!runtimeKeys.has(key)) throw Error(`Missing Russian runtime copy in ${file}`);
      usedRuntimeKeys.add(key);
    }
    // These explicitly inventoried presentation files contain no fixture text or
    // translated catalogs. Include expressions, function arguments and templates:
    // a ternary inside accessibilityLabel must not evade the locale boundary.
    const userLiteral = ts.isJsxText(node) || ts.isStringLiteral(node)
      || ts.isNoSubstitutionTemplateLiteral(node) || ts.isTemplateHead(node)
      || ts.isTemplateMiddle(node) || ts.isTemplateTail(node);
    if (userLiteral && /[А-Яа-яЁё]/.test(node.text)) throw Error(`Uncatalogued user-facing copy in ${file}:${ast.getLineAndCharacterOfPosition(node.getStart(ast)).line + 1}`);
  });
}
// No native/OS ceremony, fixture content, legal notice, user name or message is rewritten by this guard.
console.log(JSON.stringify({verified: true, files: files.length, runtimeKeys: usedRuntimeKeys.size, scope: 'explicit shared/account presentation; catalog key parity additionally checked by TypeScript'}));
function parse(file) { return ts.createSourceFile(file, fs.readFileSync(path.join(root, file), 'utf8'), ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX); }
function walk(node, visit) { visit(node); ts.forEachChild(node, child => walk(child, visit)); }
