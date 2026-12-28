package com.cl3t4p.packsync.boot;

import java.io.IOException;
import java.io.InputStream;
import java.net.URL;
import java.net.URLClassLoader;

/**
 * Child-first isolated classloader for {@code packsync-core.jar}.
 * Delegates ONLY JDK classes and the frozen {@code com.cl3t4p.packsync.bootapi.*} ABI to the parent.
 * Everything else — including core's own relocated Bouncy Castle — loads strictly from {@code coreJarUrl}.
 *
 * Closing this classloader releases all open JAR file handles immediately (including on Windows).
 */
public final class CoreClassLoader extends URLClassLoader {
    public CoreClassLoader(URL coreJarUrl, ClassLoader bootLoader) {
        super("packsync-core", new URL[]{coreJarUrl}, bootLoader);
    }

    @Override
    protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
        synchronized (getClassLoadingLock(name)) {
            Class<?> c = findLoadedClass(name);
            if (c != null) return c;

            // Only delegate JDK classes and the frozen boot-api ABI to parent
            if (name.startsWith("java.")
                    || name.startsWith("javax.")
                    || name.startsWith("jdk.")
                    || name.startsWith("sun.")
                    || name.startsWith("com.cl3t4p.packsync.bootapi.")) {
                return super.loadClass(name, resolve);
            }

            // Everything else — including core's own relocated Bouncy Castle — loads strictly from core JAR
            try {
                c = findClass(name);
                if (resolve) resolveClass(c);
                return c;
            } catch (ClassNotFoundException ignored) {
                return super.loadClass(name, resolve);
            }
        }
    }

    @Override
    public URL getResource(String name) {
        URL u = findResource(name);
        return u != null ? u : super.getResource(name);
    }

    @Override
    public InputStream getResourceAsStream(String name) {
        URL url = getResource(name);
        if (url == null) return null;
        try {
            var conn = url.openConnection();
            conn.setUseCaches(false);
            return conn.getInputStream();
        } catch (IOException e) {
            return null;
        }
    }
}
