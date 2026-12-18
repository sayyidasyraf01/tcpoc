namespace TcConsole.Services;

public static class PocRoutes
{
    public static readonly IReadOnlyDictionary<string, string> ApiTests = new Dictionary<string, string>
    {
        ["/tc/services/reg/saveWorkerPersonalDetails"] = "WORKER_REGISTRATION",
        ["/tc/services/reg/searchWorker"] = "SEARCH_WORKER",
        ["/tc/services/reg/acknowledgePrintSlip"] = "PRINT_ACKNOWLEDGEMENT",
        ["/tc/services/reg/workerListForCollate"] = "COLLATE_MEDICAL_REPORTS",
        ["/tc/services/reg/saveOrSubmitWorkerMedicalReport"] = "SUBMIT_MEDICAL_REPORT",
        ["/tc/services/reg/approveWorkerMedicalReport"] = "APPROVE_MEDICAL_REPORT",
        ["/tc/services/reg/saveWorkerDocument"] = "UPLOAD_WORKER_DOCUMENTS"
    };
    public const string GenerateKeys = "/tc/services/sec/generatePcKeys";
    public const string AuthorizeEnrollment = "/tc/services/sec/authorizePcEnrollment";
    public const string VerifyPc = "/tc/services/sec/verifyPc";
    public const string Login = "/tc/services/auth/authorize";
    public const string AccountSignIn = "/tc/services/auth/pocAccountSignIn";
    public const string Echo = "/poc/echo";
}
