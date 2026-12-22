/** How each package manager forces the version of a nested dependency. */
export function overrideInstructions(
  packageManager: string,
  name: string,
  version: string,
): string | null {
  switch (packageManager) {
    case 'npm':
      return `Add "overrides": { "${name}": "${version}" } to package.json and reinstall.`;
    case 'pnpm':
      return `Add ${name}: ${version} under "overrides" in pnpm-workspace.yaml (or "pnpm.overrides" in package.json) and reinstall.`;
    case 'yarn':
    case 'yarn-berry':
      return `Add "resolutions": { "${name}": "${version}" } to package.json and reinstall.`;
    case 'maven': {
      const [group, artifact] = name.split(':');
      return `Pin ${group}:${artifact} to ${version} in <dependencyManagement> of your pom.xml.`;
    }
    case 'nuget':
      return `Reference ${name} ${version} directly in the project file (or centrally with transitive pinning).`;
    case 'uv':
      return `Add "${name}>=${version}" to [tool.uv] override-dependencies in pyproject.toml.`;
    default:
      // pip, Poetry, Pipenv and Cargo cannot override a declared range.
      return null;
  }
}
