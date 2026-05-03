const express = require("express");
const fileUpload = require("express-fileupload");
const fs = require("fs");
const path = require("path");

const app = express();
const host = process.env.HOST || "127.0.0.1";
const port = process.env.PORT || 3000;

const vulnerabilitiesPath = path.join(__dirname, "vulnerabilities.json");
const vulnerabilities = JSON.parse(fs.readFileSync(vulnerabilitiesPath, "utf8"));

app.use(
  fileUpload({
    createParentPath: false,
    limits: { fileSize: 1024 * 1024 }
  })
);

app.use(express.static(path.join(__dirname, "public")));

app.get("/", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

app.post("/check", (req, res) => {
  const projectType = normalizeProjectType(req.body && req.body.projectType);

  if (!projectType || !vulnerabilities[projectType]) {
    return res.status(400).json({ error: "Выберите тип проекта для проверки." });
  }

  const uploadedFile = req.files && (req.files.projectFile || req.files.requirements);

  if (!uploadedFile) {
    return res.status(400).json({ error: getMissingFileMessage(projectType) });
  }

  const fileContent = uploadedFile.data.toString("utf8");

  try {
    const results =
      projectType === "javascript"
        ? parseJavaScriptPackage(fileContent, vulnerabilities.javascript)
        : parsePythonRequirements(fileContent, vulnerabilities.python);

    return res.json({ results });
  } catch (error) {
    return res.status(400).json({ error: error.message });
  }
});

function normalizeProjectType(projectType) {
  return typeof projectType === "string" ? projectType.trim().toLowerCase() : "";
}

function getMissingFileMessage(projectType) {
  return projectType === "javascript"
    ? "Загрузите файл package.json"
    : "Загрузите файл requirements.txt";
}

function parsePythonRequirements(fileContent, ecosystemVulnerabilities) {
  const lines = fileContent.split(/\r?\n/);

  return lines
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith("#"))
    .map((line) => {
      const separatorIndex = line.indexOf("==");

      if (separatorIndex === -1) {
        return {
          name: line,
          status: "неверный формат"
        };
      }

      const library = line.slice(0, separatorIndex).trim().toLowerCase();
      const version = line.slice(separatorIndex + 2).trim();
      const vulnerableVersions = ecosystemVulnerabilities[library] || [];
      const isVulnerable = vulnerableVersions.includes(version);

      return {
        name: `${library}@${version}`,
        status: isVulnerable ? "УЯЗВИМО" : "безопасно"
      };
    });
}

function parseJavaScriptPackage(fileContent, ecosystemVulnerabilities) {
  let parsedPackage;

  try {
    parsedPackage = JSON.parse(fileContent);
  } catch (error) {
    throw new Error("Файл package.json содержит некорректный JSON.");
  }

  const dependencyGroups = [
    ...getDependencyEntries(parsedPackage.dependencies),
    ...getDependencyEntries(parsedPackage.devDependencies)
  ];

  return dependencyGroups.map(([library, rawVersion]) => {
    const normalizedLibrary = library.trim().toLowerCase();
    const displayVersion = String(rawVersion).trim();
    const normalizedVersion = normalizeJavaScriptVersion(displayVersion);
    const vulnerableVersions = ecosystemVulnerabilities[normalizedLibrary] || [];
    const isVulnerable = vulnerableVersions.includes(normalizedVersion);

    return {
      name: `${library}@${displayVersion}`,
      status: isVulnerable ? "УЯЗВИМО" : "безопасно"
    };
  });
}

function getDependencyEntries(dependencies) {
  if (!dependencies || typeof dependencies !== "object" || Array.isArray(dependencies)) {
    return [];
  }

  return Object.entries(dependencies);
}

function normalizeJavaScriptVersion(version) {
  const cleanedVersion = version.trim().replace(/^[~^]/, "");
  const match = cleanedVersion.match(/\d+(?:\.\d+){0,2}/);

  return match ? match[0] : cleanedVersion.toLowerCase();
}

if (require.main === module) {
  app.listen(port, host, () => {
    console.log(`Server started on http://${host}:${port}`);
  });
}

module.exports = {
  app,
  parsePythonRequirements,
  parseJavaScriptPackage,
  normalizeJavaScriptVersion
};
