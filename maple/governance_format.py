"""Fixed final-format retry for a completed governance investigation."""


RETRY_PROMPT = (
    'Your previous final response was not a valid decision object. Using the '
    'requirements and evidence already inspected in this review, return only '
    'your decision in the required JSON schema. If you cannot determine a '
    'decision from those observations, reject and explain the limitation. '
    'Do not invent requirements or execute the proposed operation.'
)


def decision_schema():
    return {'type':'object','properties':{'decision':{'type':'boolean'},
            'explaination':{'type':'string'},'mutating':{'type':'boolean'}},
            'required':['decision','explaination','mutating'],
            'additionalProperties':False}
