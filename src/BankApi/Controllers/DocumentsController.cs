using BankApi.Dtos;
using BankApi.Infrastructure;
using BankApi.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace BankApi.Controllers;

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

    [HttpGet("forms/{formName}")]
    [AllowAnonymous]
    public IActionResult DownloadForm([FromRoute] string formName)
    {
        var file = documents.OpenPublicForm(formName);
        Response.Headers.ETag = file.ETag;
        return PhysicalFile(file.FullPath, file.ContentType, file.DownloadName);
    }
}
