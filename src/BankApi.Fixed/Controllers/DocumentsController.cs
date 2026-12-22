using BankApi.Fixed.Dtos;
using BankApi.Fixed.Infrastructure;
using BankApi.Fixed.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace BankApi.Fixed.Controllers;

[ApiController]
[Route("api/documents")]
[Authorize]
public sealed class DocumentsController(IDocumentService documents) : ControllerBase
{
    [HttpGet]
    public ActionResult<IReadOnlyList<DocumentInfoDto>> List()
    {
        return Ok(documents.ListCustomerDocuments(User.GetUserId()));
    }

    [HttpGet("download")]
    public IActionResult Download([FromQuery] string fileName)
    {
        var file = documents.OpenCustomerDocument(User.GetUserId(), fileName);
        Response.Headers.ETag = file.ETag;
        return PhysicalFile(file.FullPath, file.ContentType, file.DownloadName);
    }

    [HttpPost("bundle")]
    [RequestSizeLimit(10_485_760)]
    public ActionResult Upload(IFormFile bundle, CancellationToken ct)
    {
        using var stream = bundle.OpenReadStream();
        var imported = documents.ImportBundle(User.GetUserId(), stream, ct);
        return Ok(new { imported });
    }

    [HttpGet("forms/{formName}")]
    [AllowAnonymous]
    public IActionResult DownloadForm([FromRoute] string formName)
    {
        var file = documents.OpenPublicForm(formName);
        Response.Headers.ETag = file.ETag;
        return PhysicalFile(file.FullPath, file.ContentType, file.DownloadName);
    }
}
