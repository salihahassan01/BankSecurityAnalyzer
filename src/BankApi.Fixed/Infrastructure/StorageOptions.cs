namespace BankApi.Fixed.Infrastructure;

public sealed class StorageOptions
{
    public const string SectionName = "Storage";

    /// <summary>Customer documents, one sub-folder per user id. Relative to the content root.</summary>
    public string DocumentsPath { get; set; } = Path.Combine("storage", "documents");

    /// <summary>Public, downloadable bank forms. Relative to the content root.</summary>
    public string FormsPath { get; set; } = Path.Combine("storage", "forms");
}

public sealed class StatementOptions
{
    public const string SectionName = "Statements";

    /// <summary>HTML-to-PDF converter executable (wkhtmltopdf-compatible CLI).</summary>
    public string PdfConverterPath { get; set; } = "wkhtmltopdf";

    public int ConverterTimeoutSeconds { get; set; } = 30;
}
