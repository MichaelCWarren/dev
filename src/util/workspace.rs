use std::path::{Path, PathBuf};

use super::paths::DevHome;
use crate::error::DevError;

/// Where a devcontainer config was found.
#[derive(Debug, Clone)]
pub enum ConfigSource {
    /// A concrete `devcontainer.json` ready to use.
    Direct(PathBuf),
    /// A `recipe.json` that needs composition before use.
    Recipe(PathBuf),
}

/// Find the config source for a workspace (recipe or direct config).
///
/// Search order:
/// 1. `<workspace>/.devcontainer/recipe.json` → Recipe
/// 2. `<workspace>/.devcontainer/devcontainer.json` → Direct
/// 3. `<workspace>/.devcontainer.json` → Direct
/// 4. `~/.dev/devcontainers/<folder>/.devcontainer/recipe.json` → Recipe
/// 5. `~/.dev/devcontainers/<folder>/.devcontainer/devcontainer.json` → Direct (legacy)
pub fn find_config_source(workspace: &Path) -> Result<ConfigSource, DevError> {
    find_config_source_in(&DevHome::current(), workspace)
}

/// [`find_config_source`] against an explicit `~/.dev/` layout, so the user-scope
/// fallback in steps 4 and 5 stays inside an injected home rather than the real one.
pub fn find_config_source_in(
    dev_home: &DevHome,
    workspace: &Path,
) -> Result<ConfigSource, DevError> {
    let workspace_recipe = workspace.join(".devcontainer/recipe.json");
    let nested = workspace.join(".devcontainer/devcontainer.json");
    let root_level = workspace.join(".devcontainer.json");

    if workspace_recipe.is_file() {
        if nested.is_file() || root_level.is_file() {
            return Err(DevError::InvalidConfig(format!(
                "Found both {} and a devcontainer.json for this workspace; keep either recipe.json or devcontainer.json, not both",
                workspace_recipe.display()
            )));
        }
        return Ok(ConfigSource::Recipe(workspace_recipe));
    }

    if nested.is_file() {
        return Ok(ConfigSource::Direct(nested));
    }

    if root_level.is_file() {
        return Ok(ConfigSource::Direct(root_level));
    }

    let folder_name = workspace_folder_name(workspace);
    let user_dir = dev_home
        .devcontainers_dir()
        .join(&folder_name)
        .join(".devcontainer");

    // Check for recipe first (new flow)
    let recipe_path = user_dir.join("recipe.json");
    if recipe_path.is_file() {
        return Ok(ConfigSource::Recipe(recipe_path));
    }

    // Legacy: direct devcontainer.json
    let user_scoped = user_dir.join("devcontainer.json");
    if user_scoped.is_file() {
        return Ok(ConfigSource::Direct(user_scoped));
    }

    Err(DevError::NoConfig(workspace.display().to_string()))
}

/// The main checkout a linked git worktree belongs to, or `None` when
/// `workspace` is not the root of one.
///
/// Only a linked worktree's git dir has a `commondir` file, which is what tells
/// it from a submodule. A bare repository has no checkout to return.
pub(crate) fn main_checkout(workspace: &Path) -> Option<PathBuf> {
    let pointer = std::fs::read_to_string(workspace.join(".git")).ok()?;
    let git_dir = workspace.join(pointer.strip_prefix("gitdir:")?.trim());
    let common = std::fs::read_to_string(git_dir.join("commondir")).ok()?;
    let common = git_dir.join(common.trim()).canonicalize().ok()?;
    if common.file_name()? != ".git" {
        return None;
    }
    common.parent().map(Path::to_path_buf)
}

/// The files `git worktree add` leaves, which [`main_checkout`] reads.
/// `git_dir` is the repository's `worktrees/<name>` folder.
#[cfg(test)]
pub(crate) fn link_worktree(git_dir: &Path, worktree: &Path, pointer: &str) {
    std::fs::create_dir_all(git_dir).unwrap();
    std::fs::create_dir_all(worktree).unwrap();
    std::fs::write(git_dir.join("commondir"), "../..\n").unwrap();
    std::fs::write(worktree.join(".git"), format!("gitdir: {pointer}\n")).unwrap();
}

/// Get just the directory name of the workspace path.
pub fn workspace_folder_name(workspace: &Path) -> String {
    workspace
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "workspace".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::Path;
    use tempfile::TempDir;

    #[test]
    fn test_workspace_folder_name() {
        assert_eq!(
            workspace_folder_name(Path::new("/home/user/my-project")),
            "my-project"
        );
        assert_eq!(workspace_folder_name(Path::new("/tmp")), "tmp");
    }

    fn worktree_in(root: &Path, common_dir: &str, pointer: &str) -> PathBuf {
        let worktree = root.join("trees/fix");
        let git_dir = root.join(common_dir).join("worktrees/fix");
        link_worktree(&git_dir, &worktree, pointer);
        worktree
    }

    #[test]
    fn a_linked_worktree_names_its_main_checkout() {
        let dir = TempDir::new().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let absolute = root.join("app/.git/worktrees/fix");
        for pointer in [absolute.to_str().unwrap(), "../../app/.git/worktrees/fix"] {
            let worktree = worktree_in(&root, "app/.git", pointer);
            assert_eq!(main_checkout(&worktree), Some(root.join("app")));
        }
    }

    #[test]
    fn a_worktree_of_a_bare_repository_has_no_main_checkout() {
        let dir = TempDir::new().unwrap();
        let worktree = worktree_in(dir.path(), "app.git", "../../app.git/worktrees/fix");
        assert_eq!(main_checkout(&worktree), None);
    }

    #[test]
    fn a_submodule_or_an_ordinary_checkout_has_no_main_checkout() {
        let dir = TempDir::new().unwrap();
        let submodule = dir.path().join("sub");
        fs::create_dir_all(dir.path().join(".git/modules/sub")).unwrap();
        fs::create_dir_all(&submodule).unwrap();
        fs::write(submodule.join(".git"), "gitdir: ../.git/modules/sub\n").unwrap();

        assert_eq!(main_checkout(&submodule), None);
        assert_eq!(main_checkout(dir.path()), None);
    }

    #[test]
    fn test_find_config_missing() {
        let result = find_config_source_in(
            &DevHome::at("/nonexistent/dev-home"),
            Path::new("/nonexistent/path"),
        );
        assert!(result.is_err());
    }

    #[test]
    fn workspace_recipe_is_a_config_source() {
        let workspace = TempDir::new().unwrap();
        let devcontainer_dir = workspace.path().join(".devcontainer");
        fs::create_dir_all(&devcontainer_dir).unwrap();
        let recipe_path = devcontainer_dir.join("recipe.json");
        fs::write(
            &recipe_path,
            r#"{"globalTemplate":"rust","rootFolder":"/tmp/demo"}"#,
        )
        .unwrap();

        match find_config_source_in(
            &DevHome::at(workspace.path().join("dev-home")),
            workspace.path(),
        )
        .unwrap()
        {
            ConfigSource::Recipe(path) => assert_eq!(path, recipe_path),
            other => panic!("expected workspace recipe source, got {other:?}"),
        }
    }

    #[test]
    fn workspace_recipe_conflicts_with_workspace_devcontainer_json() {
        let workspace = TempDir::new().unwrap();
        let devcontainer_dir = workspace.path().join(".devcontainer");
        fs::create_dir_all(&devcontainer_dir).unwrap();
        fs::write(devcontainer_dir.join("recipe.json"), "{}").unwrap();
        fs::write(devcontainer_dir.join("devcontainer.json"), "{}").unwrap();

        let err = find_config_source_in(
            &DevHome::at(workspace.path().join("dev-home")),
            workspace.path(),
        )
        .unwrap_err();

        assert!(
            err.to_string().contains("both"),
            "conflict should be explicit: {err}"
        );
    }

    #[test]
    fn workspace_direct_config_remains_a_direct_source() {
        let workspace = TempDir::new().unwrap();
        let devcontainer_dir = workspace.path().join(".devcontainer");
        fs::create_dir_all(&devcontainer_dir).unwrap();
        let direct = devcontainer_dir.join("devcontainer.json");
        fs::write(&direct, "{}").unwrap();

        match find_config_source_in(
            &DevHome::at(workspace.path().join("dev-home")),
            workspace.path(),
        )
        .unwrap()
        {
            ConfigSource::Direct(path) => assert_eq!(path, direct),
            other => panic!("expected direct source, got {other:?}"),
        }
    }
}
