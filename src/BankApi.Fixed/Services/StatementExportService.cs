using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Text;
using BankApi.Fixed.Domain;
using BankApi.Fixed.Dtos;
using BankApi.Fixed.Infrastructure;
using BankApi.Fixed.Repositories;
using Microsoft.Extensions.Options;

namespace BankApi.Fixed.Services;

public interface IStatementExportService
{
    Task<ExportedFile> ExportCsvAsync(int accountId, DateOnly from, DateOnly to, CancellationToken ct);
    Task<ExportedFile> ExportPdfAsync(int accountId, DateOnly from, DateOnly to, string title, CancellationToken ct);
    Task<ExportedFile> GenerateTaxCertificateAsync(int accountId, int year, PaperSize paperSize, CancellationToken ct);
}

public sealed class StatementExportService(
    IAccountRepository accounts,
    ITransactionRepository transactions,
    IOptions<StatementOptions> options,
    ILogger<StatementExportService> logger) : IStatementExportService
{
    public async Task<ExportedFile> ExportCsvAsync(int accountId, DateOnly from, DateOnly to, CancellationToken ct)
    {
        var (account, entries) = await LoadAsync(accountId, from, to, ct);

        var csv = new StringBuilder();
        csv.AppendLine("Date,Reference,Description,Counterparty,Amount,BalanceAfter");
        foreach (var e in entries)
        {
            csv.Append(e.CreatedAt.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)).Append(',')
               .Append(CsvField(e.Reference)).Append(',')
               .Append(CsvField(e.Description)).Append(',')
               .Append(CsvField(e.CounterpartyAccountNumber ?? string.Empty)).Append(',')
               .Append(e.Amount.ToString("F2", CultureInfo.InvariantCulture)).Append(',')
               .Append(e.BalanceAfter.ToString("F2", CultureInfo.InvariantCulture))
               .AppendLine();
        }

        return new ExportedFile(Encoding.UTF8.GetBytes(csv.ToString()), "text/csv", FileName(account, from, to, "csv"));
    }

    public async Task<ExportedFile> ExportPdfAsync(int accountId, DateOnly from, DateOnly to, string title, CancellationToken ct)
    {
        var (account, entries) = await LoadAsync(accountId, from, to, ct);
        var workDir = CreateWorkDirectory();
        var htmlPath = Path.Combine(workDir, "statement.html");
        var pdfPath = Path.Combine(workDir, "statement.pdf");

        try
        {
            await File.WriteAllTextAsync(htmlPath, RenderStatementHtml(account, entries, from, to, title), ct);

            // FIX-03: no shell - the converter is started directly and the title is one discrete argument value.
            var startInfo = new ProcessStartInfo(options.Value.PdfConverterPath);
            startInfo.ArgumentList.Add("--quiet");
            startInfo.ArgumentList.Add("--title");
            startInfo.ArgumentList.Add(title);
            startInfo.ArgumentList.Add(htmlPath);
            startInfo.ArgumentList.Add(pdfPath);

            await RunConverterAsync(startInfo, ct);
            return await ReadPdfAsync(pdfPath, FileName(account, from, to, "pdf"), ct);
        }
        finally
        {
            TryDelete(workDir);
        }
    }

    public async Task<ExportedFile> GenerateTaxCertificateAsync(int accountId, int year, PaperSize paperSize, CancellationToken ct)
    {
        var from = new DateOnly(year, 1, 1);
        var to = new DateOnly(year, 12, 31);
        var (account, entries) = await LoadAsync(accountId, from, to, ct);
        var workDir = CreateWorkDirectory();
        var htmlPath = Path.Combine(workDir, "certificate.html");
        var pdfPath = Path.Combine(workDir, "certificate.pdf");

        try
        {
            await File.WriteAllTextAsync(htmlPath, RenderTaxCertificateHtml(account, entries, year), ct);

            // SAFE-07: no shell; each argument passed separately; paper size is an enum and year an int.
            var startInfo = new ProcessStartInfo(options.Value.PdfConverterPath);
            startInfo.ArgumentList.Add("--quiet");
            startInfo.ArgumentList.Add("--page-size");
            startInfo.ArgumentList.Add(paperSize.ToString());
            startInfo.ArgumentList.Add("--title");
            startInfo.ArgumentList.Add($"Interest certificate {year}");
            startInfo.ArgumentList.Add(htmlPath);
            startInfo.ArgumentList.Add(pdfPath);

            await RunConverterAsync(startInfo, ct);
            return await ReadPdfAsync(pdfPath, $"interest-certificate-{account.AccountNumber}-{year}.pdf", ct);
        }
        finally
        {
            TryDelete(workDir);
        }
    }

    private async Task<(Account Account, IReadOnlyList<Transaction> Entries)> LoadAsync(int accountId, DateOnly from, DateOnly to, CancellationToken ct)
    {
        var account = await accounts.GetByIdAsync(accountId, ct)
            ?? throw new NotFoundException($"Account {accountId} was not found.");
        var entries = await transactions.ListForPeriodAsync(
            accountId,
            from.ToDateTime(TimeOnly.MinValue, DateTimeKind.Utc),
            to.AddDays(1).ToDateTime(TimeOnly.MinValue, DateTimeKind.Utc),
            ct);
        return (account, entries);
    }

    private async Task RunConverterAsync(ProcessStartInfo startInfo, CancellationToken ct)
    {
        startInfo.UseShellExecute = false;
        startInfo.CreateNoWindow = true;
        startInfo.RedirectStandardOutput = true;
        startInfo.RedirectStandardError = true;

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(options.Value.ConverterTimeoutSeconds));

        Process? process;
        try
        {
            process = Process.Start(startInfo);
        }
        catch (Win32Exception ex)
        {
            throw new StatementGenerationException("The PDF converter is not available on this server.", ex);
        }

        using (process)
        {
            if (process is null)
            {
                throw new StatementGenerationException("The PDF converter could not be started.");
            }

            var stdout = process.StandardOutput.ReadToEndAsync(timeout.Token);
            var stderr = process.StandardError.ReadToEndAsync(timeout.Token);
            await process.WaitForExitAsync(timeout.Token);
            await Task.WhenAll(stdout, stderr);

            if (process.ExitCode != 0)
            {
                logger.LogWarning("PDF converter exited with code {ExitCode}: {Error}", process.ExitCode, (await stderr).Trim());
            }
        }
    }

    private static async Task<ExportedFile> ReadPdfAsync(string pdfPath, string downloadName, CancellationToken ct)
    {
        if (!File.Exists(pdfPath))
        {
            throw new StatementGenerationException("The PDF converter did not produce a document.");
        }

        return new ExportedFile(await File.ReadAllBytesAsync(pdfPath, ct), "application/pdf", downloadName);
    }

    private static string RenderStatementHtml(Account account, IReadOnlyList<Transaction> entries, DateOnly from, DateOnly to, string title)
    {
        var html = new StringBuilder();
        html.Append("<html><head><meta charset=\"utf-8\"><title>").Append(WebUtility.HtmlEncode(title)).Append("</title></head><body>");
        html.Append("<h1>").Append(WebUtility.HtmlEncode(title)).Append("</h1>");
        html.Append("<p>Account ").Append(WebUtility.HtmlEncode(account.AccountNumber))
            .Append(" &middot; ").Append(from.ToString("O", CultureInfo.InvariantCulture))
            .Append(" to ").Append(to.ToString("O", CultureInfo.InvariantCulture)).Append("</p>");
        html.Append("<table><tr><th>Date</th><th>Description</th><th>Amount</th><th>Balance</th></tr>");
        foreach (var e in entries)
        {
            html.Append("<tr><td>").Append(e.CreatedAt.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture))
                .Append("</td><td>").Append(WebUtility.HtmlEncode(e.Description))
                .Append("</td><td>").Append(e.Amount.ToString("F2", CultureInfo.InvariantCulture))
                .Append("</td><td>").Append(e.BalanceAfter.ToString("F2", CultureInfo.InvariantCulture))
                .Append("</td></tr>");
        }

        html.Append("</table></body></html>");
        return html.ToString();
    }

    private static string RenderTaxCertificateHtml(Account account, IReadOnlyList<Transaction> entries, int year)
    {
        var credited = entries.Where(e => e.Amount > 0).Sum(e => e.Amount);
        return $"<html><body><h1>Interest certificate {year}</h1><p>Account {WebUtility.HtmlEncode(account.AccountNumber)}</p>" +
               $"<p>Total credits: {credited.ToString("F2", CultureInfo.InvariantCulture)} {account.Currency}</p></body></html>";
    }

    /// <summary>Quotes a CSV field and neutralises spreadsheet formula prefixes.</summary>
    private static string CsvField(string value)
    {
        if (value.Length > 0 && "=+-@\t\r".Contains(value[0]))
        {
            value = "'" + value;
        }

        return "\"" + value.Replace("\"", "\"\"") + "\"";
    }

    private static string FileName(Account account, DateOnly from, DateOnly to, string extension) =>
        $"statement-{account.AccountNumber}-{from:yyyyMMdd}-{to:yyyyMMdd}.{extension}";

    private static string CreateWorkDirectory() =>
        Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "demobank-statements", Guid.NewGuid().ToString("N"))).FullName;

    private void TryDelete(string directory)
    {
        try
        {
            Directory.Delete(directory, recursive: true);
        }
        catch (IOException ex)
        {
            logger.LogDebug(ex, "Could not delete statement work directory {Directory}", directory);
        }
    }
}
