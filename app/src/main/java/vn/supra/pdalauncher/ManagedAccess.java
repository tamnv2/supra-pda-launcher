package vn.supra.pdalauncher;

import android.content.Context;
import java.util.Collections;
import java.util.Set;

/** Preserve legacy mode until authenticated enrollment; enrolled devices deny
 * all business app launches until a durable active session exists. */
final class ManagedAccess {
    private ManagedAccess() {}
    static boolean sessionAllows(Context c) {
        return !OfflineSessionJournal.enrolled(c) || OfflineSessionJournal.active(c);
    }
    static Set<String> effectivePackages(Context c) {
        return sessionAllows(c) ? Prefs.getAllowed(c) : Collections.emptySet();
    }
    static boolean mayLaunch(Context c,String pkg) {
        return sessionAllows(c) && Prefs.getAllowed(c).contains(pkg);
    }
}
