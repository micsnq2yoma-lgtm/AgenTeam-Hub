# Paraformer provider adapter

The adapter submits one private Hub blob URL per mono chunk, returns its provider
task ID to the existing job owner and polls by that ID. It uses Paraformer-v2 for
anonymous speaker IDs, millisecond sentence boundaries and an explicit usage
duration. The generic asynchronous query API documents GET. The result GET uses
the signed URL on the configured result origin, without the API bearer. Both
requests disable redirects. Task metadata is bounded to 64 KiB and each chunk
result to 32 MiB. Transport and decoding errors expose only constant messages.

The production constructor requires explicit HTTPS API and result origins. No
region or credentials are selected by default. One-time blob URL compatibility,
actual billing duration, region availability and real speaker separation still
require authorized live validation. The local test runs a generated HTTP
server on loopback and exercises submission, polling, blank filtering before
timing validation, invalid timing failure and result-origin enforcement.

The job owner must persist the provider task ID, combine chunk-relative
timestamps and scope speaker labels to their originating recognition tasks.
It must validate the assembled timeline before atomic publication and
settlement. A lost submit response has an unknown vendor outcome and does
not establish that it is safe to resubmit or charge usage.

[Paraformer HTTP API](https://help.aliyun.com/zh/model-studio/paraformer-recorded-speech-recognition-restful-api) · [Asynchronous task management](https://help.aliyun.com/zh/model-studio/manage-asynchronous-tasks)
