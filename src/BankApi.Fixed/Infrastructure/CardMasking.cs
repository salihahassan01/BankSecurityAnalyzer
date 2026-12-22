namespace BankApi.Fixed.Infrastructure;

public static class CardMasking
{
    public static string Mask(string pan)
    {
        if (string.IsNullOrEmpty(pan) || pan.Length < 4)
        {
            return "****";
        }

        return "**** **** **** " + pan[^4..];
    }
}
