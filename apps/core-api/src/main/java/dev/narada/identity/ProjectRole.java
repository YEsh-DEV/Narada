package dev.narada.identity;

public enum ProjectRole {
    VIEWER(1),
    EDITOR(2),
    OWNER(3);

    private final int level;

    ProjectRole(int level) { this.level = level; }

    public boolean satisfies(ProjectRole required) {
        return this.level >= required.level;
    }
}
