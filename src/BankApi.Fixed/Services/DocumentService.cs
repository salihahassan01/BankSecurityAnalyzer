using System.Globalization;
using System.IO.Compression;
using System.Security.Cryptography;
using BankApi.Fixed.Dtos;
using BankApi.Fixed.Infrastructure;
using Microsoft.AspNetCore.StaticFiles;
using Microsoft.Extensions.Options;

namespace BankApi.Fixed.Services;

public interface IDocumentService
{
    IReadOnlyList<DocumentInfoDto> ListCustomerDocuments(int userId);
    StoredFile OpenCustomerDocument(int userId, string fileName);
    StoredFile OpenPublicForm(string formName);
    int ImportBundle(int userId, Stream bundle, CancellationToken ct);
}

public sealed class DocumentService(IWebHostEnvironment environment, IOptions<StorageOptions> options) : IDocumentService
{
    private const int MaxBundleEntries = 50;
    private const long MaxBundleEntryBytes = 5 * 1_048_576;

    private static readonly FileExtensionContentTypeProvider ContentTypes = new();
    private static readonly HashSet<string> AllowedBundleExtensions =
        new([".pdf", ".png", ".jpg", ".jpeg", ".txt"], StringComparer.OrdinalIgnoreCase);

    private string DocumentsRoot => Path.Combine(environment.ContentRootPath, options.Value.DocumentsPath);
    private string FormsRoot => Path.Combine(environment.ContentRootPath, options.Value.FormsPath);

    public IReadOnlyList<DocumentInfoDto> ListCustomerDocuments(int userId)
    {
        var folder = new DirectoryInfo(Path.Combine(DocumentsRoot, userId.ToString(CultureInfo.InvariantCulture)));
        if (!folder.Exists)
        {
            return [];
        }

        return folder.EnumerateFiles()
            .OrderByDescending(f => f.LastWriteTimeUtc)
            .Select(f => new DocumentInfoDto(f.Name, f.Length, f.LastWriteTimeUtc))
            .ToList();
    }

    public StoredFile OpenCustomerDocument(int userId, string fileName)
    {
        // FIX-16: directory parts stripped and the resolved path confined to the caller's own folder.
        var root = Path.GetFullPath(Path.Combine(DocumentsRoot, userId.ToString(CultureInfo.InvariantCulture))) + Path.DirectorySeparatorChar;
        var path = Path.GetFullPath(Path.Combine(root, Path.GetFileName(fileName)));
        if (!path.StartsWith(root, StringComparison.Ordinal) || !File.Exists(path))
        {
            throw new NotFoundException("Document not found.");
        }

        return Describe(path);
    }

    public StoredFile OpenPublicForm(string formName)
    {
        // SAFE-06: file name stripped of directories and the resolved path is confined to the forms root.
        var root = Path.GetFullPath(FormsRoot) + Path.DirectorySeparatorChar;
        var path = Path.GetFullPath(Path.Combine(root, Path.GetFileName(formName)));
        if (!path.StartsWith(root, StringComparison.Ordinal) || !File.Exists(path))
        {
            throw new NotFoundException("Form not found.");
        }

        return Describe(path);
    }

    /// <summary>
    /// Imports a ZIP of supporting documents (payslips, ID scans) into the customer's folder.
    /// Folders inside the archive are preserved so customers can group their uploads.
    /// </summary>
    public int ImportBundle(int userId, Stream bundle, CancellationToken ct)
    {
        var folder = Path.GetFullPath(Path.Combine(DocumentsRoot, userId.ToString(CultureInfo.InvariantCulture))) + Path.DirectorySeparatorChar;
        Directory.CreateDirectory(folder);

        using var archive = new ZipArchive(bundle, ZipArchiveMode.Read);
        if (archive.Entries.Count > MaxBundleEntries)
        {
            throw new BusinessRuleException($"A bundle may contain at most {MaxBundleEntries} files.");
        }

        var imported = 0;
        foreach (var entry in archive.Entries)
        {
            ct.ThrowIfCancellationRequested();

            // Skip folder entries, macOS resource forks and unsupported file types.
            if (entry.Name.Length == 0 ||
                entry.FullName.StartsWith("__MACOSX", StringComparison.Ordinal) ||
                !AllowedBundleExtensions.Contains(Path.GetExtension(entry.Name)))
            {
                continue;
            }

            if (entry.Length > MaxBundleEntryBytes)
            {
                throw new BusinessRuleException($"'{entry.Name}' exceeds the {MaxBundleEntryBytes / 1_048_576} MB limit.");
            }

            // FIX-25: resolve the entry's full path and reject any entry that would land outside the customer folder.
            var destination = Path.GetFullPath(Path.Combine(folder, entry.FullName));
            if (!destination.StartsWith(folder, StringComparison.Ordinal))
            {
                throw new BusinessRuleException($"'{entry.FullName}' points outside the upload folder.");
            }

            Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
            entry.ExtractToFile(destination, overwrite: true);
            imported++;
        }

        return imported;
    }

    private static StoredFile Describe(string path)
    {
        var contentType = ContentTypes.TryGetContentType(path, out var type) ? type : "application/octet-stream";
        return new StoredFile(path, contentType, Path.GetFileName(path), ComputeETag(path));
    }

    private static string ComputeETag(string path)
    {
        using var stream = File.OpenRead(path);
        // SAFE-11: MD5 used only as a non-security content fingerprint for HTTP caching.
        var digest = MD5.HashData(stream);
        return "\"" + Convert.ToHexStringLower(digest) + "\"";
    }
}
