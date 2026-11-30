# Build:  docker build -f deploy/Dockerfile -t admin-toolkit .   (run from the project root)
# DOTNET_VERSION must match <TargetFramework> in the .csproj (e.g. 10.0 -> net10.0)
ARG DOTNET_VERSION=10.0

FROM mcr.microsoft.com/dotnet/sdk:${DOTNET_VERSION} AS build
ARG DOTNET_VERSION
WORKDIR /src
COPY backend/AdminToolkit.Api/ .
# make the target framework follow the image version, whatever the csproj currently says
RUN sed -i -E "s#<TargetFramework>net[0-9.]+</TargetFramework>#<TargetFramework>net${DOTNET_VERSION}</TargetFramework>#" AdminToolkit.Api.csproj \
 && dotnet publish -c Release -o /app --no-self-contained

FROM mcr.microsoft.com/dotnet/aspnet:${DOTNET_VERSION}
WORKDIR /app
COPY --from=build /app .
ENV ASPNETCORE_URLS=http://+:8080 \
    DOTNET_gcServer=0
EXPOSE 8080
# runs as the non-root user that ships with the official image
USER $APP_UID
ENTRYPOINT ["dotnet", "AdminToolkit.Api.dll"]
