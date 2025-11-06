# Users Service

Simple API gateway for a prototype microservice using YARP

still in development

## Description

Public endpoints read from appsettings

For protected endpoints custom access token validation from header and user id and api key for target service added to custom headers

correlation id added to downstream logs

Serilog with correaltionID in file sink

### Dependencies

best to use is with the Users Service of microservice

### To do list

Add SEQ instead of file sink for Serilog

Add third party token validation

Add further customisation to YARP clusters/routes

## Acknowledgments
not yet
