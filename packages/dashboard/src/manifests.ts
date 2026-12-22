/** File names that the scanner understands; everything else stays local. */
export const isManifest = (path: string): boolean =>
  RELEVANT.test(path.slice(path.lastIndexOf('/') + 1)) && !SKIPPED.test(path);
const RELEVANT =
  /^(package\.json|package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|pnpm-workspace\.yaml|pyproject\.toml|poetry\.lock|uv\.lock|Pipfile|Pipfile\.lock|.*requirements.*\.txt|Cargo\.(toml|lock)|pom\.xml|dependency-tree\.txt|.*\.(cs|fs|vb)proj|packages\.config|packages\.lock\.json|Directory\.(Build|Packages)\.props)$/i;
const SKIPPED = /(^|\/)(node_modules|\.git|\.venv|venv|target|dist|build|bin|obj)\//;

export async function readManifests(list: FileList): Promise<Record<string, string>> {
  const chosen = [...list].flatMap((file) => {
    // Folder uploads include the folder's own name.
    const path = file.webkitRelativePath.split('/').slice(1).join('/') || file.name;
    return isManifest(path) ? [{ path, file }] : [];
  });
  return Object.fromEntries(
    await Promise.all(chosen.map(async ({ path, file }) => [path, await file.text()])),
  );
}
