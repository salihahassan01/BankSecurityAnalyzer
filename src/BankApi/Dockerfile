# Build context is the repository root (see docker-compose.yml).
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /repo
COPY global.json Directory.Build.props ./
COPY src/BankApi/BankApi.csproj src/BankApi/
RUN dotnet restore src/BankApi/BankApi.csproj
COPY src/BankApi/ src/BankApi/
RUN dotnet publish src/BankApi/BankApi.csproj -c Release -o /app --no-restore

FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS runtime
WORKDIR /app
COPY --from=build /app .
ENV ASPNETCORE_URLS=http://+:8080
EXPOSE 8080
ENTRYPOINT ["dotnet", "BankApi.dll"]
