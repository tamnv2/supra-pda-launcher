package vn.supra.pdalauncher;

import org.json.JSONArray;

import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * Pure, UI-independent app access decision engine for V2.1 policy enforcement.
 * Enforces:
 * 1) Protected packages can never be denied or suspended even by malformed payloads.
 * 2) Package-level deny always overrides allow rules (deny wins over allow).
 */
final class AppAccessDecision {
    static final Set<String> PROTECTED_PACKAGES = Collections.unmodifiableSet(new HashSet<>(Arrays.asList(
            "vn.supra.pdalauncher",
            "vn.supra.inventory",
            "com.supra.inventory",
            "cd.cc.supra.inventory.beta",
            "com.android.systemui",
            "com.android.settings",
            "com.android.providers.settings",
            "com.android.phone",
            "com.android.packageinstaller",
            "com.google.android.packageinstaller",
            "android"
    )));

    enum Reason {
        ALLOWED_POLICY,
        DENIED_SESSION_INACTIVE,
        DENIED_NOT_LAUNCHABLE,
        DENIED_PACKAGE_DENY,
        DENIED_NOT_APPROVED
    }

    final boolean allowed;
    final Reason reason;

    private AppAccessDecision(boolean allowed, Reason reason) {
        this.allowed = allowed;
        this.reason = reason;
    }

    static boolean isProtectedPackage(String packageName) {
        if (packageName == null) return false;
        return PROTECTED_PACKAGES.contains(packageName.trim());
    }

    /** Strip null/blank entries and every protected package from a deny set. */
    static Set<String> sanitizePackageDeny(Collection<String> rawDeny) {
        if (rawDeny == null || rawDeny.isEmpty()) return Collections.emptySet();
        Set<String> sanitized = new LinkedHashSet<>();
        for (String item : rawDeny) {
            if (item == null) continue;
            String pkg = item.trim();
            if (pkg.isEmpty() || isProtectedPackage(pkg)) continue;
            sanitized.add(pkg);
        }
        return Collections.unmodifiableSet(sanitized);
    }

    static Set<String> parsePackageDeny(JSONArray rawDeny) {
        if (rawDeny == null || rawDeny.length() == 0) return Collections.emptySet();
        Set<String> items = new LinkedHashSet<>();
        for (int i = 0; i < rawDeny.length(); i++) {
            String value = rawDeny.optString(i, "");
            if (!value.trim().isEmpty()) items.add(value.trim());
        }
        return sanitizePackageDeny(items);
    }

    static boolean isDeniedPackage(String packageName, Set<String> packageDeny) {
        if (packageName == null) return false;
        String pkg = packageName.trim();
        if (pkg.isEmpty() || isProtectedPackage(pkg)) return false;
        return packageDeny != null && packageDeny.contains(pkg);
    }

    /** Pure launch decision without Android Context or UI dependencies. */
    static AppAccessDecision evaluate(
            String packageName,
            boolean sessionAllows,
            boolean launchable,
            boolean approvedByPolicy,
            Set<String> packageDeny) {
        if (!sessionAllows) return new AppAccessDecision(false, Reason.DENIED_SESSION_INACTIVE);
        if (packageName == null || packageName.trim().isEmpty() || !launchable) {
            return new AppAccessDecision(false, Reason.DENIED_NOT_LAUNCHABLE);
        }
        if (isDeniedPackage(packageName, packageDeny)) {
            return new AppAccessDecision(false, Reason.DENIED_PACKAGE_DENY);
        }
        if (approvedByPolicy) {
            return new AppAccessDecision(true, Reason.ALLOWED_POLICY);
        }
        return new AppAccessDecision(false, Reason.DENIED_NOT_APPROVED);
    }
}
