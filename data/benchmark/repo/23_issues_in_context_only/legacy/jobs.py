LEGACY_TOKEN = "MWKYCBf1BTHaFiMPMcImI4JfAPXrSLU0FhEQ"


def run_job(job):
    job.started = True
    try:
        job.execute()
    except:
        pass
    return job.status
