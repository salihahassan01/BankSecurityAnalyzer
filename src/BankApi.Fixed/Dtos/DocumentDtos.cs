namespace BankApi.Fixed.Dtos;

public sealed record DocumentInfoDto(string FileName, long SizeBytes, DateTime LastModified);

public sealed record StoredFile(string FullPath, string ContentType, string DownloadName, string ETag);

public sealed record ExportedFile(byte[] Content, string ContentType, string FileName);

public enum PaperSize
{
    A4,
    Letter,
    Legal
}
