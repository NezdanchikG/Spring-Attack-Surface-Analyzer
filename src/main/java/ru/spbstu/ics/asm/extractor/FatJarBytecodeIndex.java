package ru.spbstu.ics.asm.extractor;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.tree.ClassNode;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Path;
import java.util.*;
import java.util.jar.JarEntry;
import java.util.jar.JarInputStream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

public class FatJarBytecodeIndex {

    private final Map<String, byte[]> appClassBytes = new LinkedHashMap<>();
    private final Map<String, byte[]> nestedLibClassBytes = new HashMap<>();
    private final Map<String, ClassNode> parsedCache = new HashMap<>();
    private boolean nestedLibsLoaded = false;
    private final Path jarPath;

    public FatJarBytecodeIndex(Path jarPath) {
        this.jarPath = jarPath;
    }

    public void loadAppClasses() throws IOException {
        try (ZipFile zipFile = new ZipFile(jarPath.toFile())) {
            Enumeration<? extends ZipEntry> entries = zipFile.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                if (entry.isDirectory()) {
                    continue;
                }
                String name = entry.getName();
                if (name.startsWith("BOOT-INF/classes/") && name.endsWith(".class")) {
                    String internalName = name
                            .substring("BOOT-INF/classes/".length(), name.length() - ".class".length());
                    try (InputStream is = zipFile.getInputStream(entry)) {
                        appClassBytes.put(internalName, readAllBytes(is));
                    }
                }
            }
        }
    }

    private void ensureNestedLibsIndexed() throws IOException {
        if (nestedLibsLoaded) {
            return;
        }
        nestedLibsLoaded = true;
        try (ZipFile zipFile = new ZipFile(jarPath.toFile())) {
            Enumeration<? extends ZipEntry> entries = zipFile.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                if (!entry.isDirectory()
                        && entry.getName().startsWith("BOOT-INF/lib/")
                        && entry.getName().endsWith(".jar")) {
                    try (InputStream is = zipFile.getInputStream(entry);
                         JarInputStream jis = new JarInputStream(is)) {
                        JarEntry nestedEntry;
                        while ((nestedEntry = jis.getNextJarEntry()) != null) {
                            if (!nestedEntry.isDirectory() && nestedEntry.getName().endsWith(".class")) {
                                String n = nestedEntry.getName();
                                String internalName = n.substring(0, n.length() - ".class".length());
                                nestedLibClassBytes.putIfAbsent(internalName, readAllBytes(jis));
                            }
                        }
                    }
                }
            }
        }
    }

    public ClassNode getClassNode(String internalName) throws IOException {
        if (parsedCache.containsKey(internalName)) {
            return parsedCache.get(internalName);
        }
        byte[] bytes = appClassBytes.get(internalName);
        if (bytes == null) {
            ensureNestedLibsIndexed();
            bytes = nestedLibClassBytes.get(internalName);
        }
        if (bytes == null) {
            return null;
        }
        ClassReader reader = new ClassReader(bytes);
        ClassNode node = new ClassNode();
        reader.accept(node, ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
        parsedCache.put(internalName, node);
        return node;
    }

    public ClassNode getAppClassNode(String internalName) throws IOException {
        if (!appClassBytes.containsKey(internalName)) {
            return null;
        }
        return getClassNode(internalName);
    }

    public List<ClassNode> getAppClassNodes() throws IOException {
        List<ClassNode> result = new ArrayList<>(appClassBytes.size());
        for (String internalName : appClassBytes.keySet()) {
            ClassNode node = getClassNode(internalName);
            if (node != null) {
                result.add(node);
            }
        }
        return result;
    }

    public int getAppClassesCount() {
        return appClassBytes.size();
    }

    public int getIndexedLibClassesCount() {
        return nestedLibClassBytes.size();
    }

    private static byte[] readAllBytes(InputStream is) throws IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        byte[] data = new byte[8192];
        int nRead;
        while ((nRead = is.read(data, 0, data.length)) != -1) {
            buffer.write(data, 0, nRead);
        }
        return buffer.toByteArray();
    }
}
