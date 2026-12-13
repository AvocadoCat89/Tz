module Analysis where

import Control.Monad ((<=<))
import Data.Maybe (mapMaybe)

import Model
import Tree

outcomeIsFailure :: FailureTrigger -> Outcome -> Bool
outcomeIsFailure trigger = trigger . outcomeState

-- Для парирования важен порядок событий. В истории хранятся состояние
-- перед переходом и защитное действие на пройденной ветви.
type History = [(Maybe SystemState, Maybe Mitigation)]

-- Состояние описывает узел перед переходом по ветви. Поэтому отказ
-- в этом же узле учитывается при проверке выбранного защитного действия.
mitigationAfterFailure :: FailureTrigger -> History -> Bool
mitigationAfterFailure trigger = go False
  where
    go _ [] = False
    go failed ((state, action) : rest) =
        let failureSeen = failed || maybe False trigger state
            -- Третий барьер снижает ущерб. Парирование проверяем отдельно.
            mitigated = maybe False (/= LimitConsequences) action
        in (failureSeen && mitigated) || go failureSeen rest

isMitigatedFailure :: FailureTrigger -> History -> Outcome -> Bool
isMitigatedFailure trigger history outcome =
    limitedHistory history || (not (outcomeIsFailure trigger outcome) && mitigationAfterFailure trigger history)

limitedHistory :: History -> Bool
limitedHistory = any ((== Just LimitConsequences) . snd)

pathHistory :: Path -> History
pathHistory path = [(stepState step, stepMitigation step) | step <- pathSteps path]

limitedPaths :: Attack -> [Path]
limitedPaths attack = filter (limitedHistory . pathHistory) (collectPaths (attackTree attack))

parriedPaths :: Attack -> [Path]
parriedPaths attack =
    filter (mitigationAfterFailure (attackFailureTrigger attack) . pathHistory) (successfulPaths attack)

successfulPaths :: Attack -> [Path]
successfulPaths attack =
    filter (not . outcomeIsFailure (attackFailureTrigger attack) . pathOutcome)
        (collectPaths (attackTree attack))

failurePaths :: Attack -> [Path]
failurePaths attack =
    filter (outcomeIsFailure (attackFailureTrigger attack) . pathOutcome)
        (collectPaths (attackTree attack))

-- Объединённое представление включает парирование и ограничение ущерба.
mitigatedPaths :: Attack -> [Path]
mitigatedPaths attack =
    filter (\path -> isMitigatedFailure (attackFailureTrigger attack) (pathHistory path) (pathOutcome path))
        (collectPaths (attackTree attack))

hasSeverity :: Severity -> Outcome -> Bool
hasSeverity severity = any ((== severity) . consequenceSeverity) . outcomeConsequences

-- Один отказ может попасть в несколько фильтров, если его локальное
-- и системное последствия относятся к разным категориям тяжести.
pathsBySeverity :: Severity -> Attack -> [Path]
pathsBySeverity severity = filter (hasSeverity severity . pathOutcome) . failurePaths

-- Вклад отказового маршрута в V равен P × R × U. Пять баллов ущерба
-- входят в U с равными весами.
pathRisk :: ThreatRank -> Path -> Double
pathRisk rank path =
    pathProbability path * rankValue rank
        * maybe 0 damageValue (outcomeDamage (pathOutcome path))

-- Успешные исходы могут иметь последствия, но в сумму риска входят
-- только маршруты, где сработал триггер отказа в конечном состоянии.
calculateVulnerability :: Attack -> Double
calculateVulnerability attack =
    sum (map (pathRisk (attackRank attack)) (failurePaths attack))

-- Границы уровней взяты из таблицы «Уровни защищённости компонентов».
securityLevelLabel :: Double -> String
securityLevelLabel v
    | v <= 1.0  = "L4 — высокая защищённость"
    | v <= 2.0  = "L3 — средняя защищённость"
    | v <= 4.0  = "L2 — низкая защищённость"
    | otherwise = "L1 — критическая уязвимость"

totalProbability :: [Path] -> Double
totalProbability = sum . map pathProbability

successfulTree :: Attack -> Maybe EventTree
successfulTree attack =
    filterTree (\_ -> not . outcomeIsFailure (attackFailureTrigger attack)) (attackTree attack)

failureTree :: Attack -> Maybe EventTree
failureTree attack =
    filterTree (\_ -> outcomeIsFailure (attackFailureTrigger attack)) (attackTree attack)

mitigatedTree :: Attack -> Maybe EventTree
mitigatedTree attack =
    filterTree (isMitigatedFailure (attackFailureTrigger attack)) (attackTree attack)

-- В задании фильтры по тяжести построены для отказовых исходов.
-- Успешная блокировка USB-порта остаётся в дереве успешных исходов.
severityTree :: Severity -> Attack -> Maybe EventTree
severityTree severity = filterTree (\_ -> hasSeverity severity) <=< failureTree

-- Оставляем исходные условные вероятности: отфильтрованные маршруты
-- по-прежнему описывают исходы в рамках полного дерева.
filterTree :: (History -> Outcome -> Bool) -> EventTree -> Maybe EventTree
filterTree predicate = go []
  where
    go history leaf@(End outcome)
        | predicate (reverse history) outcome = Just leaf
        | otherwise = Nothing
    go history (Event name state gate branches) =
        -- Если ни одна ветвь не ведёт к подходящему листу, убираем узел целиком.
        case mapMaybe keep branches of
            [] -> Nothing
            remaining -> Just (Event name state gate remaining)
      where
        keep branch = do
            next <- go ((state, branchMitigation branch) : history) (branchNext branch)
            pure branch {branchNext = next}

-- У каждого отказового исхода проверяем наличие оценок ущерба
-- и допустимость всех пяти баллов.
validateAttack :: Attack -> [String]
validateAttack attack = validateTree (attackTree attack) ++ concatMap checkDamage (failurePaths attack)
  where
    checkDamage path = case outcomeDamage outcome of
        Nothing -> ["Для отказа «" ++ outcomeName outcome ++ "» не задан ущерб"]
        Just d ->
            [ "Ущерб вне диапазона 1–5 для отказа «" ++ outcomeName outcome ++ "»"
            | any (\score -> score < 1 || score > 5)
                [financialDamage d, reputationDamage d, operationalDamage d, legalDamage d, informationDamage d]
            ]
      where
        outcome = pathOutcome path

hasThirdBarrier :: Attack -> Bool
hasThirdBarrier =
    any (any ((== Just LimitConsequences) . stepMitigation) . pathSteps)
        . collectPaths . attackTree

-- Сумму вероятностей ветвей проверяем в узлах, а сумму вероятностей
-- маршрутов считаем по листьям полного дерева. Допуск учитывает округление Double.
auditAttack :: Attack -> [String]
auditAttack attack =
    validateAttack attack
    ++ ["Дерево не содержит маршрутов до КС" | null paths]
    ++ ["Сумма вероятностей всех маршрутов отличается от 1 (" ++ formatNumber 4 total ++ ")"
       | abs (total - 1.0) > 1e-9]
    ++ ["Нет неуспешных конечных состояний" | null (failurePaths attack)]
    ++ ["Не представлен третий барьер" | not (hasThirdBarrier attack)]
    ++ ["Нет успешных конечных состояний" | recoveryPossible, null (successfulPaths attack)]
    ++ ["Нет маршрутов с парированием отказа" | recoveryPossible, null (parriedPaths attack)]
  where
    paths = collectPaths (attackTree attack)
    total = totalProbability paths

    -- При физическом захвате третий барьер защищает данные.
    -- Потеря аппарата уже произошла, поэтому успешных КС здесь нет.
    recoveryPossible = attackName attack /= "Физический захват БПЛА"

formatAuditLine :: Int -> Attack -> String
formatAuditLine idx attack = show idx ++ ". " ++ attackName attack ++ "\n   " ++ auditSummary attack
    ++ " | Статус: " ++ case auditAttack attack of
        [] -> "ОК"
        errors -> "ОШИБКА: " ++ show errors

auditSummary :: Attack -> String
auditSummary attack =
    "Маршрутов: " ++ show (length (collectPaths (attackTree attack)))
    ++ " | Успешных КС: " ++ show (length (successfulPaths attack))
    ++ " | Парированных: " ++ show (length (parriedPaths attack))
    ++ " | Ограниченных: " ++ show (length (limitedPaths attack))
    ++ " | Отказов: " ++ show (length (failurePaths attack))
    ++ " | 3-й барьер: " ++ (if hasThirdBarrier attack then "да" else "нет")
    ++ " | V = " ++ formatNumber 4 (calculateVulnerability attack)
